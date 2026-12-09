import io
from datetime import date, timedelta

from docx import Document

from app import models, serializers


def make_project(env, **extra):
    payload = {"name": "Пентест «Ромашка»", "client_name": "АО «Ромашка»",
               "work_types": ["external"], "test_methods": ["black"]}
    payload.update(extra)
    r = env["client"].post("/api/projects", json=payload)
    assert r.status_code == 200, r.text
    return r.json()


def approve_snapshot(env, pid):
    """Создаёт версию отчёта и утверждает её администратором."""
    c = env["client"]
    admin = env["users"]["admin"]
    creator = env["users"]["creator"]
    assert c.patch(f"/api/projects/{pid}", json={"reviewer_id": admin.id}).status_code == 200
    r = c.post(f"/api/projects/{pid}/snapshots", json={"comment": "К согласованию"})
    assert r.status_code == 200, r.text
    sid = r.json()["id"]
    assert c.patch(f"/api/snapshots/{sid}", json={"status": "review"}).status_code == 200
    env["act_as"](admin)
    approved = c.patch(f"/api/snapshots/{sid}", json={"status": "approved"})
    env["act_as"](creator)
    assert approved.status_code == 200, approved.text
    return sid


def test_archive_keeps_project_readable_and_blocks_edits(env):
    c = env["client"]
    p = make_project(env, deadline=(date.today() + timedelta(days=10)).isoformat())
    pid = p["id"]
    assert p["is_archived"] is False
    assert p["executor"]["name"] == "ООО «РИТ СЕРВИС»"
    assert p["deadline_state"] == "ok"

    r = c.post(f"/api/projects/{pid}/vulns",
               json={"work_type": "external", "title": "SQL-инъекция"})
    assert r.status_code == 200, r.text

    r = c.post(f"/api/projects/{pid}/archive")
    assert r.status_code == 400
    assert "утверд" in r.json()["detail"].lower()

    sid = approve_snapshot(env, pid)
    r = c.post(f"/api/projects/{pid}/archive")
    assert r.status_code == 200, r.text
    archived = r.json()
    assert archived["is_archived"] is True
    assert archived["archived_at"]
    assert archived["status"] == "done"
    assert archived["deadline_state"] == "closed"
    assert archived["archived_snapshot_id"] == sid

    # просмотр, отчёт и журнал доступны
    assert c.get(f"/api/projects/{pid}").status_code == 200
    listed = c.get("/api/projects").json()
    assert next(x for x in listed if x["id"] == pid)["is_archived"] is True
    hist = c.get(f"/api/projects/{pid}/history")
    assert hist.status_code == 200
    assert any(e["action"] == "archive" for e in hist.json())

    report = c.get(f"/api/projects/{pid}/report")
    assert report.status_code == 200
    assert report.content[:2] == b"PK"

    # правки и новые уязвимости запрещены
    r = c.patch(f"/api/projects/{pid}", json={"name": "Новое имя"})
    assert r.status_code == 409
    assert "архив" in r.json()["detail"].lower()
    r = c.post(f"/api/projects/{pid}/vulns",
               json={"work_type": "external", "title": "Ещё одна"})
    assert r.status_code == 409

    # вернуть из архива может создатель, статус снова «в работе»
    r = c.post(f"/api/projects/{pid}/unarchive")
    assert r.status_code == 200, r.text
    restored = r.json()
    assert restored["is_archived"] is False
    assert restored["archived_at"] is None
    assert restored["status"] == "in_progress"
    assert c.patch(f"/api/projects/{pid}", json={"name": "Новое имя"}).status_code == 200


def test_archive_only_by_creator_or_admin(env):
    c = env["client"]
    p = make_project(env)
    pid = p["id"]
    env["session"].add(models.ProjectMember(project_id=pid, user_id=env["users"]["member"].id))
    env["session"].commit()

    # участник проекта видит проект, но архивировать не может
    env["act_as"](env["users"]["member"])
    assert c.get(f"/api/projects/{pid}").status_code == 200
    assert c.post(f"/api/projects/{pid}/archive").status_code == 403

    # посторонний не видит проект
    env["act_as"](env["users"]["outsider"])
    assert c.get(f"/api/projects/{pid}").status_code == 403
    assert c.post(f"/api/projects/{pid}/archive").status_code == 403

    # администратор архивирует любой проект (предварительно утвердив версию)
    env["act_as"](env["users"]["admin"])
    approve_snapshot(env, pid)
    env["act_as"](env["users"]["admin"])
    assert c.post(f"/api/projects/{pid}/archive").status_code == 200


def test_deadline_states(env, monkeypatch):
    c = env["client"]
    today = date(2026, 6, 1)
    monkeypatch.setattr(serializers, "_today", lambda: today)
    cases = [(-2, "overdue"), (0, "today"), (2, "soon"), (10, "ok")]
    for offset, expected in cases:
        p = make_project(env, name=f"Дедлайн {offset}", deadline=(today + timedelta(days=offset)).isoformat())
        assert p["deadline_state"] == expected, (offset, p)
        assert p["deadline_days"] == offset

    p = make_project(env, name="Без дедлайна")
    assert p["deadline_state"] == "none" and p["deadline_days"] is None

    r = c.patch(f"/api/projects/{p['id']}", json={"deadline": "31.12.2026"})
    assert r.status_code == 400
    assert c.get(f"/api/projects/{p['id']}").json()["deadline"] == ""

    r = c.patch(f"/api/projects/{p['id']}",
                json={"deadline": (today + timedelta(days=1)).isoformat(),
                      "status": "in_progress"})
    assert r.status_code == 200
    assert r.json()["deadline_state"] == "soon"

    r = c.patch(f"/api/projects/{p['id']}", json={"status": "завершён"})
    assert r.status_code == 400


def test_per_project_executor_used_in_report(env):
    c = env["client"]
    first = make_project(env, name="Проект 1")
    second = make_project(env, name="Проект 2")
    for pid, name, req in [
        (first["id"], "ООО «Первый исполнитель»", "ИНН 7700000001\nОГРН 111"),
        (second["id"], "ООО «Второй исполнитель»", "ИНН 7700000002"),
    ]:
        r = c.patch(f"/api/projects/{pid}",
                    json={"executor": {"name": name, "requisites": req}})
        assert r.status_code == 200, r.text
        assert r.json()["executor"]["name"] == name

    def report_text(pid):
        r = c.get(f"/api/projects/{pid}/report")
        assert r.status_code == 200
        doc = Document(io.BytesIO(r.content))
        parts = [p.text for p in doc.paragraphs]
        parts += [cell.text for t in doc.tables for row in t.rows for cell in row.cells]
        return "\n".join(parts)

    text1 = report_text(first["id"])
    text2 = report_text(second["id"])
    assert "ООО «Первый исполнитель»" in text1 and "ИНН 7700000001" in text1
    assert "ООО «Первый исполнитель»" not in text2
    assert "ООО «Второй исполнитель»" in text2 and "ИНН 7700000002" in text2
