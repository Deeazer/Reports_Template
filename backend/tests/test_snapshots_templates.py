import hashlib
import io

from docx import Document


def make_project(env, **extra):
    payload = {"name": "Пентест «Версия»", "client_name": "АО «Заказчик»",
               "work_types": ["external"], "test_methods": ["black"],
               "period_from": "01.06.2026", "period_to": "10.06.2026"}
    payload.update(extra)
    r = env["client"].post("/api/projects", json=payload)
    assert r.status_code == 200, r.text
    return r.json()


def add_vuln(env, pid, **extra):
    data = {"work_type": "external", "title": "SQL-инъекция",
            "description": "Параметр id уязвим к SQL-инъекции.",
            "recommendations": "Использовать параметризованные запросы.",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}
    data.update(extra)
    r = env["client"].post(f"/api/projects/{pid}/vulns", json=data)
    assert r.status_code == 200, r.text
    return r.json()


def make_snapshot(env, pid, comment=""):
    r = env["client"].post(f"/api/projects/{pid}/snapshots", json={"comment": comment})
    assert r.status_code == 200, r.text
    return r.json()


def approve(env, pid, sid):
    c = env["client"]
    assert c.patch(f"/api/snapshots/{sid}", json={"status": "review"}).status_code == 200
    env["act_as"](env["users"]["admin"])
    r = c.patch(f"/api/snapshots/{sid}", json={"status": "approved"})
    env["act_as"](env["users"]["creator"])
    return r


def test_snapshot_freezes_data_and_archive_requires_approved(env):
    c = env["client"]
    p = make_project(env)
    pid = p["id"]
    add_vuln(env, pid)
    admin = env["users"]["admin"]
    assert c.patch(f"/api/projects/{pid}", json={"reviewer_id": admin.id}).status_code == 200

    first = make_snapshot(env, pid, "Первая редакция")
    assert first["version"] == 1
    assert first["status"] == "draft"
    assert first["docx_size"] > 1000
    assert first["has_report"] is True
    assert first["payload"]["client_name"] == "АО «Заказчик»"

    report = c.get(f"/api/snapshots/{first['id']}/report")
    assert report.status_code == 200
    assert hashlib.sha256(report.content).hexdigest() == first["docx_sha256"]

    # после фиксации данные проекта можно менять — версия не меняется
    assert c.patch(f"/api/projects/{pid}", json={"client_name": "АО «Новый заказчик»"}).status_code == 200
    frozen = c.get(f"/api/snapshots/{first['id']}").json()
    assert frozen["payload"]["client_name"] == "АО «Заказчик»"
    doc = Document(io.BytesIO(c.get(f"/api/snapshots/{first['id']}/report").content))
    assert "АО «Заказчик»" in "\n".join(p.text for p in doc.paragraphs)

    second = make_snapshot(env, pid, "Вторая редакция")
    assert second["version"] == 2
    diff = c.get(f"/api/snapshots/{second['id']}/diff?against=1").json()
    assert diff["from"] == 1 and diff["to"] == 2
    assert any(x["field"] == "client_name" for x in diff["project"])

    # в архив уходит только утверждённая версия
    refused = c.post(f"/api/projects/{pid}/archive")
    assert refused.status_code == 400
    assert "утверд" in refused.json()["detail"].lower()

    approved = approve(env, pid, first["id"])
    assert approved.status_code == 200, approved.text
    archived = c.post(f"/api/projects/{pid}/archive")
    assert archived.status_code == 200, archived.text
    assert archived.json()["archived_snapshot_id"] == first["id"]
    assert c.get(f"/api/snapshots/{first['id']}/report").status_code == 200

    # утверждённую версию нельзя менять, архив — тоже
    assert c.patch(f"/api/snapshots/{first['id']}", json={"status": "draft"}).status_code == 409
    assert c.patch(f"/api/snapshots/{second['id']}", json={"comment": "поздно"}).status_code == 409

    restored = c.post(f"/api/projects/{pid}/unarchive")
    assert restored.status_code == 200
    assert restored.json()["archived_snapshot_id"] is None


def test_snapshot_transitions_and_readiness(env):
    c = env["client"]
    p = make_project(env, client_name="")
    pid = p["id"]
    admin = env["users"]["admin"]
    c.patch(f"/api/projects/{pid}", json={"reviewer_id": admin.id})
    s = make_snapshot(env, pid)
    sid = s["id"]

    assert c.patch(f"/api/snapshots/{sid}", json={"status": "approved"}).status_code == 400
    assert c.patch(f"/api/snapshots/{sid}", json={"status": "review"}).status_code == 200

    # утверждать может ревьюер, но не черновик с ошибками
    env["act_as"](env["users"]["member"])
    assert c.patch(f"/api/snapshots/{sid}", json={"status": "approved"}).status_code == 403
    env["act_as"](admin)
    blocked = c.patch(f"/api/snapshots/{sid}", json={"status": "approved"})
    assert blocked.status_code == 400
    assert "не готова" in blocked.json()["detail"]
    env["act_as"](env["users"]["creator"])

    # ошибка в проекте исправляется новой версией, а не правкой снимка
    c.patch(f"/api/projects/{pid}", json={"client_name": "АО «Готовый»"})
    s2 = make_snapshot(env, pid)
    assert c.patch(f"/api/snapshots/{s2['id']}", json={"status": "review"}).status_code == 200
    env["act_as"](admin)
    assert c.patch(f"/api/snapshots/{s2['id']}", json={"status": "approved"}).status_code == 200
    assert c.patch(f"/api/snapshots/{s2['id']}", json={"status": "sent"}).status_code == 200
    env["act_as"](env["users"]["creator"])

    assert c.patch(f"/api/snapshots/{s2['id']}", json={"status": "draft"}).status_code == 400
    assert c.delete(f"/api/snapshots/{s2['id']}").status_code == 400
    env["act_as"](admin)
    assert c.patch(f"/api/snapshots/{sid}", json={"status": "draft"}).status_code == 200
    env["act_as"](env["users"]["creator"])
    assert c.delete(f"/api/snapshots/{sid}").status_code == 200


def test_snapshot_comments_target_finding_and_lock(env):
    c = env["client"]
    p = make_project(env)
    pid = p["id"]
    v = add_vuln(env, pid)
    s = make_snapshot(env, pid)
    sid = s["id"]

    r = c.post(f"/api/snapshots/{sid}/comments",
               json={"target_type": "section", "target_title": "1.6 Реквизиты сторон",
                     "body": "Проверить реквизиты заказчика."})
    assert r.status_code == 200, r.text
    assert len(r.json()["comments"]) == 1

    r = c.post(f"/api/snapshots/{sid}/comments",
               json={"target_type": "vuln", "target_id": v["id"],
                     "body": "Добавить ссылку на WSTG."})
    assert r.status_code == 200, r.text
    comment = r.json()["comments"][-1]
    assert comment["target_type"] == "vuln"
    assert comment["target_title"] == "SQL-инъекция"
    assert comment["author_id"] == env["users"]["creator"].id

    assert c.post(f"/api/snapshots/{sid}/comments",
                  json={"target_type": "vuln", "target_id": 99999, "body": "Нет"}).status_code == 400
    assert c.post(f"/api/snapshots/{sid}/comments",
                  json={"target_type": "section", "target_title": "", "body": "Нет"}).status_code == 400

    assert c.delete(f"/api/snapshots/{sid}/comments/{comment['id']}").status_code == 200
    assert len(c.get(f"/api/snapshots/{sid}").json()["comments"]) == 1

    assert c.patch(f"/api/snapshots/{sid}", json={"status": "review"}).status_code == 200
    assert c.post(f"/api/snapshots/{sid}/comments",
                  json={"target_type": "project", "body": "Проверяю."}).status_code == 200

    admin = env["users"]["admin"]
    c.patch(f"/api/projects/{pid}", json={"reviewer_id": admin.id})
    env["act_as"](admin)
    assert c.patch(f"/api/snapshots/{sid}", json={"status": "approved"}).status_code == 200
    env["act_as"](env["users"]["creator"])
    assert c.post(f"/api/snapshots/{sid}/comments",
                  json={"target_type": "project", "body": "После утверждения"}).status_code == 400
    assert c.patch(f"/api/snapshots/{sid}", json={"review_comment": "после"}).status_code == 400


def test_templates_are_copied_into_project(env):
    c = env["client"]
    t = c.post("/api/templates", json={
        "title": "Открытый каталог",
        "category": "Веб",
        "description": "Сервер отдаёт листинг каталога.",
        "recommendations": "Отключить autoindex.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "owasp": "A05", "wstg": "WSTG-CONF-04",
        "threat_codes": ["УБИ.001"], "tags": ["web", "misconfig"],
    })
    assert t.status_code == 200, t.text
    tid = t.json()["id"]
    assert t.json()["severity"] == "Средняя"

    found = c.get("/api/templates", params={"q": "каталог", "tag": "web"}).json()
    assert [x["id"] for x in found] == [tid]

    env["act_as"](env["users"]["member"])
    assert c.get(f"/api/templates/{tid}").status_code == 200
    assert c.patch(f"/api/templates/{tid}", json={"title": "Чужое"}).status_code == 403
    env["act_as"](env["users"]["creator"])
    assert c.patch(f"/api/templates/{tid}", json={"title": "Открытый каталог v2"}).status_code == 200

    p = make_project(env)
    v = c.post(f"/api/projects/{p['id']}/vulns/from-template",
               json={"template_id": tid, "work_type": "external"})
    assert v.status_code == 200, v.text
    assert v.json()["title"] == "Открытый каталог v2"
    assert v.json()["owasp"] == "A05"
    assert v.json()["threat_codes"] == ["УБИ.001"]

    saved = c.post(f"/api/vulns/{v.json()['id']}/save-as-template", json={"title": "Из проекта"})
    assert saved.status_code == 200
    assert saved.json()["description"] == "Сервер отдаёт листинг каталога."
    assert saved.json()["id"] != tid

    assert c.delete(f"/api/templates/{tid}").status_code == 200
    assert c.get(f"/api/templates/{tid}").status_code == 404


def test_readiness_endpoint_and_reviewers(env):
    c = env["client"]
    p = make_project(env, client_name="")
    pid = p["id"]
    r = c.get(f"/api/projects/{pid}/readiness").json()
    assert r["ready"] is False
    assert any(x["code"] == "client_name" and x["level"] == "error" for x in r["checks"])

    add_vuln(env, pid, cvss_vector="CVSS:3.1/AV:N/AC:L")
    r = c.get(f"/api/projects/{pid}/readiness").json()
    assert any(x["code"] == "vuln_cvss" for x in r["checks"])

    assert c.get(f"/api/projects/{pid}/reviewers").status_code == 200
    env["act_as"](env["users"]["member"])
    assert c.get(f"/api/projects/{pid}/reviewers").status_code == 403
    env["act_as"](env["users"]["creator"])


def test_reviewer_can_open_project_and_approve(env):
    c = env["client"]
    admin = env["users"]["admin"]
    reviewer = env["users"]["reviewer"]
    p = make_project(env)
    pid = p["id"]
    assert c.patch(f"/api/projects/{pid}", json={"reviewer_id": reviewer.id}).status_code == 200
    s = make_snapshot(env, pid)
    assert c.patch(f"/api/snapshots/{s['id']}", json={"status": "review"}).status_code == 200

    env["act_as"](reviewer)
    assert c.get(f"/api/projects/{pid}").status_code == 200
    assert any(x["id"] == pid for x in c.get("/api/projects").json())
    assert c.patch(f"/api/snapshots/{s['id']}", json={"status": "approved"}).status_code == 200
    # ревьюер не управляет архивом, если он не создатель и не администратор
    assert c.post(f"/api/projects/{pid}/archive").status_code == 403

    env["act_as"](admin)
    assert c.delete(f"/api/users/{reviewer.id}").status_code == 200
    assert c.get(f"/api/projects/{pid}").json()["reviewer_id"] is None
