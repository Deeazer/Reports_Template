"""Выпуск и сравнение версий отчёта."""
import copy
import hashlib
import logging
import os
import shutil
import subprocess
import uuid

from sqlalchemy import func

from . import models, readiness
from .config import UPLOAD_DIR
from .report import build_report

log = logging.getLogger("app.snapshots")

STATUS_LABELS = {
    "draft": "Черновик",
    "review": "На проверке",
    "approved": "Утверждён",
    "sent": "Отправлен",
}


def snapshot_dir(project_id, version=None):
    path = os.path.join(UPLOAD_DIR, "snapshots", str(project_id))
    if version is not None:
        path = os.path.join(path, f"v{version}")
    return path


def _rel(path):
    return os.path.relpath(path, UPLOAD_DIR).replace("\\", "/")


def snapshot_dict(s, with_payload=False, with_checks=False):
    data = {
        "id": s.id,
        "project_id": s.project_id,
        "version": s.version,
        "status": s.status,
        "status_label": STATUS_LABELS.get(s.status, s.status),
        "comment": s.comment or "",
        "review_comment": s.review_comment or "",
        "comments": s.comments or [],
        "created_by": s.created_by,
        "created_by_name": s.creator.short_name if s.creator else None,
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "approved_by_name": s.approver.short_name if s.approver else None,
        "approved_at": s.approved_at.isoformat() if s.approved_at else None,
        "sent_at": s.sent_at.isoformat() if s.sent_at else None,
        "docx_size": s.docx_size or 0,
        "docx_sha256": s.docx_sha256 or "",
        "pdf_size": s.pdf_size or 0,
        "pdf_sha256": s.pdf_sha256 or "",
        "has_report": bool(s.docx_path),
        "has_pdf": bool(s.pdf_path),
        "files_count": len(s.files or {}),
        "checks_summary": {
            "ready": bool((s.checks or {}).get("ready")),
            "errors": (s.checks or {}).get("errors", 0),
            "warnings": (s.checks or {}).get("warnings", 0),
        },
    }
    if with_payload:
        data["payload"] = s.payload or {}
    if with_checks:
        data["checks"] = s.checks or {"ready": True, "errors": 0, "warnings": 0, "checks": []}
    return data


def latest_approved(db, project_id):
    return (db.query(models.ReportSnapshot)
            .filter(models.ReportSnapshot.project_id == project_id,
                    models.ReportSnapshot.status.in_(("approved", "sent")))
            .order_by(models.ReportSnapshot.version.desc())
            .first())


def _make_pdf(docx_path, root, version):
    """Конвертирует DOCX в PDF, если в системе есть LibreOffice."""
    binary = shutil.which("soffice") or shutil.which("libreoffice")
    if not binary:
        return None
    target = os.path.join(root, f"v{version}.pdf")
    profile = f"file:///tmp/lo_{uuid.uuid4().hex}"
    cmd = [binary, "--headless", "--norestore", f"-env:UserInstallation={profile}",
           "--convert-to", "pdf", "--outdir", root, docx_path]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.warning("PDF не создан: %s", exc)
        return None
    if proc.returncode != 0 or not os.path.isfile(target) or os.path.getsize(target) == 0:
        log.warning("PDF не создан: %s", (proc.stderr or "")[-500:])
        return None
    return target


def create_snapshot(db, user, project, data, settings, comment=""):
    """Фиксирует данные проекта и собирает DOCX из копии изображений."""
    # в версию не попадают служебные токены Yonote
    settings = {k: v for k, v in (settings or {}).items() if not str(k).startswith("yonote")}
    version = (db.query(func.max(models.ReportSnapshot.version))
               .filter(models.ReportSnapshot.project_id == project.id).scalar() or 0) + 1
    root = snapshot_dir(project.id, version)
    os.makedirs(root, exist_ok=True)
    try:
        files = {}
        for v in project.vulns:
            for im in v.images:
                src = os.path.join(UPLOAD_DIR, im.filename)
                if not os.path.isfile(src):
                    continue
                name = f"v{im.id}{os.path.splitext(im.filename)[1]}"
                shutil.copyfile(src, os.path.join(root, name))
                files[f"v{im.id}"] = name
        for im in project.images:
            src = os.path.join(UPLOAD_DIR, im.filename)
            if not os.path.isfile(src):
                continue
            name = f"p{im.id}{os.path.splitext(im.filename)[1]}"
            shutil.copyfile(src, os.path.join(root, name))
            files[f"p{im.id}"] = name

        snapshot = models.ReportSnapshot(
            project_id=project.id, version=version, status="draft",
            comment=comment or "", payload={}, settings=settings or {},
            checks=readiness.evaluate(data, settings),
            files=files, created_by=user.id,
        )
        db.add(snapshot)
        db.flush()

        payload = copy.deepcopy(data)
        for v in payload.get("vulns") or []:
            for im in v.get("images") or []:
                if f"v{im['id']}" in files:
                    im["url"] = f"/api/snapshots/{snapshot.id}/images/v{im['id']}"
        for im in payload.get("images") or []:
            if f"p{im['id']}" in files:
                im["url"] = f"/api/snapshots/{snapshot.id}/images/p{im['id']}"

        img_map = {im.id: files[f"v{im.id}"] for v in project.vulns for im in v.images
                   if f"v{im.id}" in files}
        img_map.update({f"p{im.id}": files[f"p{im.id}"] for im in project.images
                        if f"p{im.id}" in files})
        buffer = build_report(payload, settings or {}, root, img_map)
        blob = buffer.getvalue()
        filename = f"v{version}.docx"
        path = os.path.join(root, filename)
        with open(path, "wb") as fh:
            fh.write(blob)

        snapshot.payload = payload
        snapshot.docx_path = _rel(path)
        snapshot.docx_sha256 = hashlib.sha256(blob).hexdigest()
        snapshot.docx_size = len(blob)

        pdf = _make_pdf(path, root, version)
        if pdf:
            with open(pdf, "rb") as fh:
                pdf_blob = fh.read()
            snapshot.pdf_path = _rel(pdf)
            snapshot.pdf_sha256 = hashlib.sha256(pdf_blob).hexdigest()
            snapshot.pdf_size = len(pdf_blob)
        return snapshot
    except Exception:
        shutil.rmtree(root, ignore_errors=True)
        raise


def delete_snapshot_files(snapshot):
    shutil.rmtree(snapshot_dir(snapshot.project_id, snapshot.version), ignore_errors=True)


def delete_project_files(project_id):
    shutil.rmtree(snapshot_dir(project_id), ignore_errors=True)


def _value(value):
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return value
    return value


PROJECT_FIELDS = [
    ("name", "Название"),
    ("client_name", "Заказчик"),
    ("client_requisites", "Реквизиты заказчика"),
    ("object_description", "Описание объекта"),
    ("period_from", "Период с"),
    ("period_to", "Период по"),
    ("deadline", "Дедлайн"),
    ("status", "Статус"),
    ("tech_sites", "Технологические участки"),
]

VULN_FIELDS = [
    ("title", "Название"),
    ("description", "Описание"),
    ("recommendations", "Рекомендации"),
    ("cvss_vector", "CVSS-вектор"),
    ("severity", "Критичность"),
    ("work_type", "Вид работ"),
    ("fstec_k", "ФСТЭК К"),
    ("fstec_l", "ФСТЭК Л"),
    ("fstec_p", "ФСТЭК П"),
    ("fstec_e", "ФСТЭК Э"),
    ("fstec_h", "ФСТЭК Н"),
]


def diff_payload(base, other):
    """Что изменилось между версиями base (старая) и other (новая)."""
    project = []
    for key, label in PROJECT_FIELDS:
        before, after = _value(base.get(key)), _value(other.get(key))
        if before != after:
            project.append({"field": key, "label": label, "before": before, "after": after})
    for sub, label in (("name", "Исполнитель"), ("requisites", "Реквизиты исполнителя")):
        before = _value((base.get("executor") or {}).get(sub))
        after = _value((other.get("executor") or {}).get(sub))
        if before != after:
            project.append({"field": f"executor.{sub}", "label": label,
                            "before": before, "after": after})

    old = {v.get("id"): v for v in base.get("vulns") or []}
    new = {v.get("id"): v for v in other.get("vulns") or []}
    added = [{"id": i, "title": v.get("title") or "Без названия"} for i, v in new.items() if i not in old]
    removed = [{"id": i, "title": v.get("title") or "Без названия"} for i, v in old.items() if i not in new]
    changed = []
    for i in old.keys() & new.keys():
        fields = []
        for key, label in VULN_FIELDS:
            if _value(old[i].get(key)) != _value(new[i].get(key)):
                fields.append({"field": key, "label": label,
                               "before": _value(old[i].get(key)), "after": _value(new[i].get(key))})
        if fields:
            changed.append({"id": i, "title": new[i].get("title") or "Без названия", "fields": fields})
    return {
        "from": base.get("version"),
        "to": other.get("version"),
        "project": project,
        "findings": {"added": added, "removed": removed, "changed": changed},
    }
