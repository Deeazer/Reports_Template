"""Проверка готовности отчёта.

Проверки не блокируют сохранение версии: черновик можно зафиксировать с
замечаниями. Утверждение версии с ошибками запрещено — warnings допустимы.
"""
from datetime import date, datetime


def _parse_day(value):
    value = (value or "").strip()
    if not value:
        return None
    for fmt in ("%d.%m.%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmt).date()
        except ValueError:
            continue
    return None


def _iso_day(value):
    try:
        return date.fromisoformat((value or "").strip())
    except ValueError:
        return None


def evaluate(data, settings=None):
    checks = []

    def add(level, code, message, field="", vuln=None):
        item = {"level": level, "code": code, "message": message, "field": field}
        if vuln is not None:
            item["vuln_id"] = vuln.get("id")
            item["vuln_title"] = vuln.get("title") or "Без названия"
        checks.append(item)

    def text(value):
        return bool((value or "").strip())

    if not text(data.get("name")):
        add("error", "project_name", "Не заполнено название проекта", "name")
    if not text(data.get("client_name")):
        add("error", "client_name", "Не заполнено наименование заказчика", "client_name")
    if not (data.get("work_types") or []):
        add("error", "work_types", "Не выбран ни один вид работ", "work_types")
    executor = data.get("executor") or {}
    if not text(executor.get("name")):
        add("error", "executor_name", "Не указан исполнитель (раздел 1.6)", "executor")

    if not text(data.get("object_description")):
        add("warning", "object_description", "Описание объекта оценки пустое — будет сформировано автоматически",
            "object_description")
    if not text(data.get("tech_sites")):
        add("warning", "tech_sites", "Не указаны технологические участки (1.3)", "tech_sites")
    if not text(data.get("client_requisites")):
        add("warning", "client_requisites", "Не заполнены реквизиты заказчика (1.6)", "client_requisites")
    if not text(executor.get("requisites")):
        add("warning", "executor_requisites", "Не заполнены реквизиты исполнителя (1.6)", "executor")
    if not text(data.get("period_from")) or not text(data.get("period_to")):
        add("warning", "period", "Не указан полный период работ", "period")

    start = _parse_day(data.get("period_from"))
    finish = _parse_day(data.get("period_to"))
    if start and finish and start > finish:
        add("error", "period_order", "Дата начала работ позже даты окончания", "period")
    due = _iso_day(data.get("deadline"))
    if finish and due and finish > due:
        add("warning", "period_deadline", "Период работ заканчивается позже дедлайна проекта", "period")

    approvals = data.get("approvals") or []
    if not approvals:
        add("warning", "approvals", "Не заполнены подписанты (раздел 2)", "approvals")
    for i, a in enumerate(approvals, 1):
        if not text(a.get("name")):
            add("warning", "approval_name", f"У подписанта № {i} не указано ФИО", "approvals")
        if not text(a.get("position")):
            add("warning", "approval_position", f"У подписанта № {i} не указана должность", "approvals")
        if not text(a.get("date")):
            add("warning", "approval_date", f"У подписанта № {i} не указана дата", "approvals")

    if not (data.get("executors") or []):
        add("warning", "team", "Не заполнен состав исполнителей (1.7)", "executors")

    vulns = data.get("vulns") or []
    if not vulns:
        add("warning", "vulns", "В отчёте нет ни одной находки", "vulns")
    for v in vulns:
        title = (v.get("title") or "").strip()
        if not title:
            add("error", "vuln_title", "У находки не заполнено название", "vulns", v)
        if not text(v.get("description")):
            add("warning", "vuln_description", f"«{title or 'Без названия'}»: пустое описание", "vulns", v)
        if not text(v.get("recommendations")):
            add("warning", "vuln_recommendations",
                f"«{title or 'Без названия'}»: не заполнены рекомендации", "vulns", v)
        if (v.get("cvss_vector") or "").strip() and v.get("cvss_error"):
            add("error", "vuln_cvss", f"«{title or 'Без названия'}»: {v['cvss_error']}", "vulns", v)
        for im in v.get("images") or []:
            if not text(im.get("caption")):
                add("warning", "image_caption",
                    f"«{title or 'Без названия'}»: у изображения нет подписи", "vulns", v)

    for im in data.get("images") or []:
        if not text(im.get("caption")):
            add("warning", "project_image_caption", "У изображения проекта нет подписи", "images")

    errors = sum(1 for c in checks if c["level"] == "error")
    warnings = sum(1 for c in checks if c["level"] == "warning")
    return {
        "ready": errors == 0,
        "errors": errors,
        "warnings": warnings,
        "checks": checks,
    }
