"""Превращает ORM-объекты в dict и добавляет вычисляемые поля."""
from datetime import date, datetime, timedelta, timezone

from . import models, scoring

# Дедлайн — календарная дата; сутки считаем по Москве (UTC+3 без перехода).
MSK = timezone(timedelta(hours=3))


def _today():
    return datetime.now(MSK).date()


def _name(u):
    return u.short_name if u else None


def _ts(dt):
    return dt.isoformat() if dt else None


def _deadline(p):
    """Состояние дедлайна для списка проектов и карточки.

    closed — проект завершён или в архиве: срок больше не отслеживается.
    """
    raw = p.deadline or ""
    if not raw:
        return "", "none", None
    try:
        due = date.fromisoformat(raw)
    except ValueError:
        return raw, "invalid", None
    days = (due - _today()).days
    if p.is_archived or p.status == "done":
        return raw, "closed", days
    if days < 0:
        return raw, "overdue", days
    if days == 0:
        return raw, "today", days
    if days <= 3:
        return raw, "soon", days
    return raw, "ok", days


def vuln_dict(v: "models.Vulnerability", settings_fstec=None) -> dict:
    data = {
        "id": v.id,
        "project_id": v.project_id,
        "work_type": v.work_type,
        "order_index": v.order_index,
        "title": v.title,
        "description": v.description,
        "scope": v.scope,
        "tools": v.tools,
        "detected_at": v.detected_at,
        "cvss_vector": v.cvss_vector,
        "intruder_models": v.intruder_models,
        "threat_codes": v.threat_codes or [],
        "interface_codes": v.interface_codes or [],
        "availability": v.availability,
        "ease": v.ease,
        "fstec_k": v.fstec_k,
        "fstec_l": v.fstec_l,
        "fstec_p": v.fstec_p,
        "fstec_e": v.fstec_e,
        "fstec_h": v.fstec_h,
        "poc": v.poc,
        "exploitation_result": v.exploitation_result,
        "recommendations": v.recommendations,
        "owasp": v.owasp or "",
        "wstg": v.wstg or "",
        "created_by": v.created_by,
        "created_by_name": _name(v.creator),
        "updated_by": v.updated_by,
        "updated_by_name": _name(v.updater),
        "created_at": _ts(v.created_at),
        "updated_at": _ts(v.updated_at),
        "images": [
            {"id": im.id, "caption": im.caption, "block": im.block,
             "order_index": im.order_index, "url": f"/api/images/{im.id}"}
            for im in v.images
        ],
    }
    data.update(scoring.recompute_vuln(data, settings_fstec))
    return data


def project_dict(p: "models.Project", with_vulns=True, settings_fstec=None) -> dict:
    deadline, deadline_state, deadline_days = _deadline(p)
    d = {
        "id": p.id,
        "name": p.name,
        "client_name": p.client_name,
        "client_requisites": p.client_requisites,
        "object_description": p.object_description,
        "test_methods": p.test_methods or [],
        "work_types": p.work_types or [],
        "period_from": p.period_from,
        "period_to": p.period_to,
        "deadline": deadline,
        "deadline_state": deadline_state,
        "deadline_days": deadline_days,
        "tech_sites": p.tech_sites,
        "status": p.status,
        "is_archived": bool(p.is_archived),
        "archived_at": _ts(p.archived_at),
        "intruders": p.intruders or [],
        "interfaces": p.interfaces or [],
        "active_interfaces": scoring.active_interfaces(p.interfaces or [], p.work_types or []),
        "threats": p.threats or [],
        "tools": p.tools or [],
        "executors": p.executors or [],
        "executor": p.executor or {},
        "scope": p.scope or {},
        "approvals": p.approvals or [],
        "security_notes": p.security_notes or {},
        "social": p.social or {},
        "dos": p.dos or {},
        "wireless": p.wireless or {},
        "vuln_sort": p.vuln_sort or {},
        "images": [{"id": im.id, "section": im.section, "caption": im.caption,
                    "order_index": im.order_index, "url": f"/api/project-images/{im.id}"}
                   for im in p.images],
        "member_ids": [m.user_id for m in p.members],
        "reviewer_id": p.reviewer_id,
        "reviewer_name": _name(p.reviewer),
        "archived_snapshot_id": p.archived_snapshot_id,
        "created_by": p.created_by,
        "created_by_name": _name(p.creator),
        "updated_by": p.updated_by,
        "updated_by_name": _name(p.updater),
        "created_at": _ts(p.created_at),
        "updated_at": _ts(p.updated_at),
    }
    d["social_stats"] = scoring.social_stats(d["social"])
    if with_vulns:
        vulns = [vuln_dict(v, settings_fstec) for v in p.vulns]
        d["vulns"] = vulns
        d["summary"] = scoring.summary_tables(vulns, p.work_types or [], p.security_notes or {},
                                              d["social_stats"], d["dos"], d["wireless"],
                                              vuln_sort=p.vuln_sort or {})
        for v in vulns:
            # угрозы, которые будут подобраны, если в карточке ничего не отмечено
            v["auto_threat_codes"] = scoring.auto_threat_codes(v, p.threats or [])
        d["auto_threats"] = scoring.actual_threats(vulns, p.threats or [], p.interfaces or [],
                                                   social_stats=d["social_stats"] if "social" in (p.work_types or []) else None)
    return d
