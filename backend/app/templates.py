"""Библиотека типовых находок: значения копируются в проект."""
from . import models, scoring

# Поля, которые есть у находки: category/language относятся только к шаблону.
VULN_TEXT_FIELDS = [
    "title", "description", "recommendations", "cvss_vector",
    "fstec_k", "fstec_l", "fstec_p", "fstec_e", "fstec_h", "owasp", "wstg",
]


def template_dict(t: "models.FindingTemplate") -> dict:
    data = {
        "id": t.id,
        "title": t.title,
        "category": t.category or "",
        "description": t.description or "",
        "recommendations": t.recommendations or "",
        "cvss_vector": t.cvss_vector or "",
        "fstec_k": t.fstec_k or "",
        "fstec_l": t.fstec_l or "",
        "fstec_p": t.fstec_p or "",
        "fstec_e": t.fstec_e or "",
        "fstec_h": t.fstec_h or "",
        "owasp": t.owasp or "",
        "wstg": t.wstg or "",
        "threat_codes": t.threat_codes or [],
        "tags": t.tags or [],
        "language": t.language or "ru",
        "created_by": t.created_by,
        "created_by_name": t.creator.short_name if t.creator else None,
        "created_at": t.created_at.isoformat() if t.created_at else None,
        "updated_at": t.updated_at.isoformat() if t.updated_at else None,
    }
    probe = dict(data)
    probe.update(scoring.recompute_vuln(probe))
    data["cvss_score"] = probe.get("cvss_score")
    data["severity"] = probe.get("severity") or scoring.severity_from_score(None)
    data["cvss_error"] = probe.get("cvss_error") or ""
    return data


def template_from_vuln(v, title=None) -> dict:
    return {
        "title": (title or v.title or "").strip(),
        "description": v.description or "",
        "recommendations": v.recommendations or "",
        "cvss_vector": v.cvss_vector or "",
        "fstec_k": v.fstec_k or "",
        "fstec_l": v.fstec_l or "",
        "fstec_p": v.fstec_p or "",
        "fstec_e": v.fstec_e or "",
        "fstec_h": v.fstec_h or "",
        "owasp": v.owasp or "",
        "wstg": v.wstg or "",
        "threat_codes": list(v.threat_codes or []),
        "tags": [],
        "language": "ru",
    }


def vuln_fields_from_template(t) -> dict:
    data = {key: getattr(t, key) or "" for key in VULN_TEXT_FIELDS}
    data["threat_codes"] = list(t.threat_codes or [])
    return data
