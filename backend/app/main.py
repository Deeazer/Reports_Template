import os
import time
import uuid
from datetime import datetime, date
from urllib.parse import quote
from fastapi import (FastAPI, Depends, HTTPException, status, UploadFile, File,
                     Form, Response, Body)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from sqlalchemy import text

from .db import Base, engine, get_db
from . import models, schemas, refdata, security, serializers, scoring, audit
from . import snapshots, readiness
from . import templates as template_lib
from .crud_settings import get_all_settings, set_setting, fstec_settings
from .security import (current_user, require_admin, can_access_project,
                       hash_password, verify_password, create_token)
from .config import ADMIN_LOGIN, ADMIN_PASSWORD, UPLOAD_DIR
from .report import build_report
from .integrations.yonote import YonoteClient, YonoteError
from .integrations.yonote_import import parse_project, parse_vuln, extract_images

app = FastAPI(title="Генератор отчётов по пентесту", version="1.0")

app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_methods=["*"],
    allow_headers=["*"], allow_credentials=False,
)

os.makedirs(UPLOAD_DIR, exist_ok=True)


# --------------------------------------------------------------------------
# Инициализация БД + сид администратора (ждём поднятия postgres)
# --------------------------------------------------------------------------
@app.on_event("startup")
def startup():
    for attempt in range(30):
        try:
            with engine.connect() as c:
                c.execute(text("SELECT 1"))
            break
        except Exception:
            time.sleep(2)
    from .migrate import run_migrations
    run_migrations()
    from .db import SessionLocal
    db = SessionLocal()
    try:
        if not db.query(models.User).filter_by(login=ADMIN_LOGIN).first():
            db.add(models.User(login=ADMIN_LOGIN, full_name="Администратор",
                               password_hash=hash_password(ADMIN_PASSWORD), role="admin"))
            db.commit()
    finally:
        db.close()


@app.get("/api/health")
def health():
    return {"status": "ok"}


# --------------------------------------------------------------------------
# Auth
# --------------------------------------------------------------------------
@app.post("/api/auth/login", response_model=schemas.Token)
def login(form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(models.User).filter_by(login=form.username).first()
    if not user or not verify_password(form.password, user.password_hash) or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Неверный логин или пароль")
    return schemas.Token(access_token=create_token(user), id=user.id, role=user.role,
                         full_name=user.short_name, login=user.login)


@app.get("/api/auth/me", response_model=schemas.UserOut)
def me(user: models.User = Depends(current_user)):
    return user


# --------------------------------------------------------------------------
# Users (админ)
# --------------------------------------------------------------------------
@app.get("/api/users", response_model=list[schemas.UserOut])
def list_users(db: Session = Depends(get_db), _: models.User = Depends(require_admin)):
    return db.query(models.User).order_by(models.User.id).all()


def _apply_name(u, last=None, first=None, middle=None, full=None):
    """Части ФИО задаются отдельно; full_name собирается из них.
    Если пришло только full_name (старый клиент), оно раскладывается по пробелам."""
    if last is None and first is None and middle is None and full is not None:
        parts = full.split()
        if len(parts) >= 2:
            last, first, middle = parts[0], parts[1], " ".join(parts[2:])
        else:
            u.last_name = u.first_name = u.middle_name = ""
            u.full_name = full.strip()
            return
    if last is not None: u.last_name = last.strip()
    if first is not None: u.first_name = first.strip()
    if middle is not None: u.middle_name = middle.strip()
    u.compose_full_name()


@app.post("/api/users", response_model=schemas.UserOut)
def create_user(data: schemas.UserCreate, db: Session = Depends(get_db),
                _: models.User = Depends(require_admin)):
    if db.query(models.User).filter_by(login=data.login).first():
        raise HTTPException(400, "Пользователь с таким логином уже существует")
    if data.role not in ("admin", "executor"):
        raise HTTPException(400, "Недопустимая роль")
    u = models.User(login=data.login, position=data.position,
                    role=data.role, password_hash=hash_password(data.password))
    has_parts = data.last_name or data.first_name or data.middle_name
    _apply_name(u, *( (data.last_name, data.first_name, data.middle_name, None) if has_parts
                      else (None, None, None, data.full_name)))
    if not u.full_name:
        raise HTTPException(400, "Укажите фамилию и имя пользователя")
    db.add(u); db.commit(); db.refresh(u)
    return u


@app.patch("/api/users/{uid}", response_model=schemas.UserOut)
def update_user(uid: int, data: schemas.UserUpdate, db: Session = Depends(get_db),
                _: models.User = Depends(require_admin)):
    u = db.get(models.User, uid)
    if not u:
        raise HTTPException(404, "Не найдено")
    if any(x is not None for x in (data.last_name, data.first_name, data.middle_name, data.full_name)):
        _apply_name(u, data.last_name, data.first_name, data.middle_name, data.full_name)
        if not u.full_name:
            raise HTTPException(400, "Укажите фамилию и имя пользователя")
    if data.position is not None: u.position = data.position
    if data.role is not None: u.role = data.role
    if data.is_active is not None: u.is_active = data.is_active
    if data.password: u.password_hash = hash_password(data.password)
    db.commit(); db.refresh(u)
    return u


@app.delete("/api/users/{uid}")
def delete_user(uid: int, db: Session = Depends(get_db),
                admin: models.User = Depends(require_admin)):
    u = db.get(models.User, uid)
    if not u:
        raise HTTPException(404, "Не найдено")
    if u.id == admin.id:
        raise HTTPException(400, "Нельзя удалить самого себя")
    # проекты пользователя остаются: снимаем назначения и авторство,
    # иначе внешние ключи не дадут удалить запись
    db.query(models.ProjectMember).filter_by(user_id=u.id).delete()
    db.query(models.Project).filter_by(created_by=u.id).update({"created_by": None})
    db.query(models.Project).filter_by(updated_by=u.id).update({"updated_by": None})
    db.query(models.Project).filter_by(reviewer_id=u.id).update({"reviewer_id": None})
    db.query(models.Vulnerability).filter_by(created_by=u.id).update({"created_by": None})
    db.query(models.Vulnerability).filter_by(updated_by=u.id).update({"updated_by": None})
    db.query(models.ProjectImage).filter_by(created_by=u.id).update({"created_by": None})
    db.query(models.ReportSnapshot).filter_by(created_by=u.id).update({"created_by": None})
    db.query(models.ReportSnapshot).filter_by(approved_by=u.id).update({"approved_by": None})
    db.query(models.FindingTemplate).filter_by(created_by=u.id).update({"created_by": None})
    # в журнале остаётся снимок имени, ссылка на пользователя снимается
    db.query(models.AuditEntry).filter_by(user_id=u.id).update({"user_id": None})
    db.delete(u); db.commit()
    return {"ok": True}


# --------------------------------------------------------------------------
# Settings (чтение — любой авторизованный, запись — админ)
# --------------------------------------------------------------------------
@app.get("/api/settings")
def read_settings(db: Session = Depends(get_db), _: models.User = Depends(current_user)):
    data = get_all_settings(db)
    data.pop("bdu", None)      # перечень БДУ отдаётся отдельно (/api/bdu)
    data.pop("yonote", None)   # настройки интеграции — через свой эндпоинт
    # персональные токены Yonote (yonote_token:<id>) наружу не отдаём
    for k in [k for k in data if str(k).startswith("yonote_token:")]:
        data.pop(k, None)
    return data


@app.put("/api/settings/{key}")
def write_setting(key: str, value: dict | list = Body(...), db: Session = Depends(get_db),
                  _: models.User = Depends(require_admin)):
    return {"key": key, "value": set_setting(db, key, value)}


def _bdu(db):
    """Перечень БДУ: загруженный администратором (thrlist.xlsx), иначе встроенный."""
    from .crud_settings import get_setting
    return get_setting(db, "bdu") or refdata.BDU


@app.get("/api/bdu")
def read_bdu(db: Session = Depends(get_db), _: models.User = Depends(current_user)):
    """Перечень угроз БДУ ФСТЭК России для подстановки наименований."""
    b = _bdu(db)
    return {"source": b.get("source"), "retrieved": b.get("retrieved"), "threats": b["threats"]}


@app.post("/api/settings/bdu-import")
def import_bdu(file: UploadFile = File(...), db: Session = Depends(get_db),
               admin: models.User = Depends(require_admin)):
    """Загрузка thrlist.xlsx с bdu.fstec.ru: обновляет перечень БДУ, дополняет каталог
    угроз по умолчанию и каталоги всех проектов (заполняются только пустые поля)."""
    from .bdu_import import parse_thrlist
    try:
        bdu = parse_thrlist(file.file.read())
    except Exception as e:
        raise HTTPException(400, f"Не удалось прочитать файл: {e}")
    set_setting(db, "bdu", bdu)
    settings = get_all_settings(db)
    set_setting(db, "threats", refdata.complete_threats(settings.get("threats"), bdu))
    changed = 0
    for p in db.query(models.Project):
        full = refdata.complete_threats(p.threats, bdu)
        if full != (p.threats or []):
            p.threats = full
            audit.log(db, admin, p.id, "project", p.id, "update", p.name, ["threats"])
            changed += 1
    db.commit()
    return {"ok": True, "threats": len(bdu["threats"]), "retrieved": bdu["retrieved"], "projects_updated": changed}


# --------------------------------------------------------------------------
# Интеграция с Yonote (yonote.ru)
# --------------------------------------------------------------------------
def _yonote_cfg(db) -> dict:
    """Общие настройки интеграции (адрес пространства и коллекция по умолчанию).
    Задаёт администратор; токен сюда НЕ входит — он персональный."""
    from .crud_settings import get_setting
    return get_setting(db, "yonote") or {}


def _yonote_token(db, user) -> str:
    """Персональный API-токен пользователя (каждый указывает свой)."""
    from .crud_settings import get_setting
    rec = get_setting(db, f"yonote_token:{user.id}")
    return (rec.get("token") or "").strip() if isinstance(rec, dict) else ""


def _yonote_client(db, user) -> YonoteClient:
    """Клиент Yonote: общий адрес + персональный токен текущего пользователя."""
    base = (_yonote_cfg(db).get("base_url") or "").strip()
    token = _yonote_token(db, user)
    if not base:
        raise HTTPException(400, "Адрес Yonote не настроен администратором "
                                 "(Настройки → Интеграция с Yonote)")
    if not token:
        raise HTTPException(400, "Укажите свой персональный API-токен Yonote "
                                 "в настройках (Настройки → Интеграция с Yonote)")
    return YonoteClient(base, token)


@app.get("/api/integrations/yonote/config")
def yonote_get_config(db: Session = Depends(get_db), user: models.User = Depends(current_user)):
    """Настройки интеграции. Адрес и коллекция — общие (меняет админ); токен
    персональный, наружу не отдаётся — только признак его наличия у этого
    пользователя."""
    cfg = _yonote_cfg(db)
    return {"base_url": cfg.get("base_url", ""), "collection_id": cfg.get("collection_id", ""),
            "has_token": bool(_yonote_token(db, user)), "is_admin": user.role == "admin"}


@app.put("/api/integrations/yonote/config")
def yonote_set_config(data: schemas.YonoteConfig, db: Session = Depends(get_db),
                      user: models.User = Depends(current_user)):
    # персональный токен: сохраняем только непустой (пустой — оставить прежний)
    if data.token:
        set_setting(db, f"yonote_token:{user.id}", {"token": data.token.strip()})
    # адрес и коллекция по умолчанию — общие, менять может только админ
    if user.role == "admin" and (data.base_url is not None or data.collection_id is not None):
        cfg = dict(_yonote_cfg(db))
        if data.base_url is not None:
            cfg["base_url"] = data.base_url.strip()
        if data.collection_id is not None:
            cfg["collection_id"] = data.collection_id.strip()
        set_setting(db, "yonote", cfg)
    cfg = _yonote_cfg(db)
    return {"base_url": cfg.get("base_url", ""), "collection_id": cfg.get("collection_id", ""),
            "has_token": bool(_yonote_token(db, user)), "is_admin": user.role == "admin"}


@app.post("/api/integrations/yonote/test")
def yonote_test(db: Session = Depends(get_db), user: models.User = Depends(current_user)):
    try:
        return {"ok": True, **_yonote_client(db, user).auth_info()}
    except YonoteError as e:
        raise HTTPException(400, str(e))


@app.get("/api/integrations/yonote/collections")
def yonote_collections(db: Session = Depends(get_db), user: models.User = Depends(current_user)):
    try:
        return {"collections": _yonote_client(db, user).collections()}
    except YonoteError as e:
        raise HTTPException(400, str(e))


@app.get("/api/integrations/yonote/documents")
def yonote_documents(collection_id: str = "", db: Session = Depends(get_db),
                     user: models.User = Depends(current_user)):
    cid = collection_id or _yonote_cfg(db).get("collection_id") or ""
    if not cid:
        raise HTTPException(400, "Не выбрана коллекция Yonote")
    try:
        return {"documents": _yonote_client(db, user).documents(cid)}
    except YonoteError as e:
        raise HTTPException(400, str(e))


@app.get("/api/integrations/yonote/tree")
def yonote_tree(collection_id: str = "", db: Session = Depends(get_db),
                user: models.User = Depends(current_user)):
    """Дерево документов коллекции — для навигации к документам-уязвимостям."""
    cid = collection_id or _yonote_cfg(db).get("collection_id") or ""
    if not cid:
        raise HTTPException(400, "Не выбрана коллекция Yonote")
    try:
        return {"tree": _yonote_client(db, user).tree(cid)}
    except YonoteError as e:
        raise HTTPException(400, str(e))


def _import_yonote_doc(db, user, parsed: dict) -> models.Project:
    """Создаёт проект и уязвимости из разобранного документа Yonote."""
    s = get_all_settings(db)
    pj = parsed["project"]
    work_types = refdata.enabled_work_types(pj.get("work_types") or [])
    p = models.Project(
        name=pj.get("name") or "Импортированный проект",
        client_name=pj.get("client_name", ""),
        client_requisites=pj.get("client_requisites", ""),
        object_description=pj.get("object_description", ""),
        work_types=work_types,
        period_from=pj.get("period_from", ""),
        period_to=pj.get("period_to", ""),
        tech_sites=pj.get("tech_sites") or refdata.DEFAULT_TECH_SITES,
        created_by=user.id, updated_by=user.id,
        intruders=s.get("intruders", refdata.DEFAULT_INTRUDERS),
        interfaces=s.get("interfaces", refdata.DEFAULT_INTERFACES),
        threats=refdata.complete_threats(s.get("threats", refdata.DEFAULT_THREATS), _bdu(db)),
        tools=s.get("tools", refdata.DEFAULT_TOOLS),
        executors=[],
    )
    db.add(p); db.flush()
    # уязвимости: вид работ по умолчанию — первый доступный в проекте
    default_wt = work_types[0] if work_types else ""
    counters = {}
    vuln_fields = {"title", "description", "scope", "tools", "detected_at", "cvss_vector",
                   "intruder_models", "poc", "exploitation_result", "recommendations", "owasp", "wstg"}
    for vd in parsed["vulns"]:
        wt = vd.get("work_type") or default_wt
        if wt not in work_types:
            wt = default_wt
        if not wt:
            continue
        n = counters.get(wt, 0)
        counters[wt] = n + 1
        fields = {k: v for k, v in vd.items() if k in vuln_fields and k != "work_type"}
        db.add(models.Vulnerability(project_id=p.id, work_type=wt, order_index=n,
                                    created_by=user.id, updated_by=user.id, **fields))
    audit.log(db, user, p.id, "project", p.id, "create", p.name)
    return p


@app.post("/api/integrations/yonote/import")
def yonote_import(data: schemas.YonoteImport, db: Session = Depends(get_db),
                  user: models.User = Depends(current_user)):
    """Импорт выбранных документов Yonote как проектов приложения (с уязвимостями)."""
    if not data.document_ids:
        raise HTTPException(400, "Не выбрано ни одного документа")
    client = _yonote_client(db, user)
    results = []
    for did in data.document_ids:
        try:
            doc = client.document(did)
            parsed = parse_project(doc["title"], doc["text"])
            p = _import_yonote_doc(db, user, parsed)
            db.commit()   # каждый документ — отдельной транзакцией
            results.append({"document_id": did, "ok": True, "project_id": p.id,
                            "name": p.name, "vulns": len(parsed["vulns"])})
        except YonoteError as e:
            db.rollback()
            results.append({"document_id": did, "ok": False, "error": str(e)})
        except Exception as e:  # noqa: BLE001 — не валим весь импорт из-за одного документа
            db.rollback()
            results.append({"document_id": did, "ok": False, "error": f"Ошибка разбора: {e}"})
    return {"results": results, "imported": sum(1 for r in results if r.get("ok"))}


_VULN_IMPORT_FIELDS = {"title", "description", "scope", "tools", "detected_at", "cvss_vector",
                       "intruder_models", "poc", "exploitation_result", "recommendations", "owasp", "wstg"}

_IMG_EXT_BY_CT = {"image/png": ".png", "image/jpeg": ".jpg", "image/jpg": ".jpg",
                  "image/gif": ".gif", "image/webp": ".webp", "image/bmp": ".bmp"}


def _save_bytes_image(content: bytes, url: str, content_type: str) -> str:
    """Сохраняет скачанную картинку в UPLOAD_DIR, возвращает имя файла."""
    ext = _IMG_EXT_BY_CT.get((content_type or "").lower())
    if not ext:
        ext = os.path.splitext(url.split("?")[0])[1].lower()
    if ext not in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"):
        ext = ".png"
    fname = f"{uuid.uuid4().hex}{ext}"
    with open(os.path.join(UPLOAD_DIR, fname), "wb") as f:
        f.write(content)
    return fname


def _import_block_images(db, client, vuln, md_text: str, block: str):
    """Выносит картинки из markdown-блока (PoC/результаты): скачивает каждую,
    сохраняет и привязывает к уязвимости как VulnImage. Возвращает текст без
    картинок и число привязанных изображений. Недоступные картинки пропускает."""
    clean, images = extract_images(md_text or "")
    n = db.query(models.VulnImage).filter_by(vuln_id=vuln.id, block=block).count()
    saved = 0
    for img in images:
        try:
            content, ct = client.fetch_file(img["url"])
        except YonoteError:
            continue
        if not content:
            continue
        fname = _save_bytes_image(content, img["url"], ct)
        db.add(models.VulnImage(vuln_id=vuln.id, filename=fname,
                                orig_name=(img["url"].split("/")[-1].split("?")[0] or fname)[:512],
                                caption=(img.get("caption") or "")[:1024],
                                block=block, order_index=n))
        n += 1
        saved += 1
    return clean, saved


@app.post("/api/projects/{pid}/vulns/import-yonote")
def yonote_import_vulns(pid: int, data: schemas.YonoteVulnImport, db: Session = Depends(get_db),
                        user: models.User = Depends(current_user)):
    """Импорт документов-уязвимостей Yonote как уязвимостей проекта.
    Один документ = одна готовая уязвимость (см. docs/yonote-integration.md)."""
    p = _load_project(db, pid, user, need_write=True)
    if not data.document_ids:
        raise HTTPException(400, "Не выбрано ни одного документа")
    work_types = p.work_types or []
    if not work_types:
        raise HTTPException(400, "У проекта нет видов работ — импортировать уязвимости некуда")
    forced = data.work_type if data.work_type in work_types else None
    default_wt = forced or work_types[0]
    client = _yonote_client(db, user)
    # текущие счётчики порядка по видам работ
    base = {wt: db.query(models.Vulnerability).filter_by(project_id=pid, work_type=wt).count()
            for wt in work_types}
    results = []
    for did in data.document_ids:
        try:
            doc = client.document(did)
            vd = parse_vuln(doc["title"], doc["text"])
            wt = forced or (vd.get("work_type") if vd.get("work_type") in work_types else None) or default_wt
            n = base.get(wt, 0); base[wt] = n + 1
            fields = {k: val for k, val in vd.items() if k in _VULN_IMPORT_FIELDS and k != "work_type"}
            v = models.Vulnerability(project_id=pid, work_type=wt, order_index=n,
                                     created_by=user.id, updated_by=user.id, **fields)
            db.add(v); db.flush()
            # картинки из PoC и результатов эксплуатации — скачиваем и привязываем,
            # из текста блока ссылки убираем
            imgs = 0
            for field_name, block in (("poc", "poc"), ("exploitation_result", "result")):
                clean, saved = _import_block_images(db, client, v, getattr(v, field_name) or "", block)
                setattr(v, field_name, clean)
                imgs += saved
            audit.log(db, user, pid, "vuln", v.id, "create", v.title)
            _touch(p, user)
            db.commit()
            results.append({"document_id": did, "ok": True, "vuln_id": v.id,
                            "title": v.title, "work_type": wt, "images": imgs})
        except YonoteError as e:
            db.rollback()
            results.append({"document_id": did, "ok": False, "error": str(e)})
        except Exception as e:  # noqa: BLE001
            db.rollback()
            results.append({"document_id": did, "ok": False, "error": f"Ошибка разбора: {e}"})
    return {"results": results, "imported": sum(1 for r in results if r.get("ok"))}


@app.get("/api/refdata")
def read_refdata(_: models.User = Depends(current_user)):
    """Справочники для форм (виды работ, методы, показатели ФСТЭК, уровни)."""
    return {
        "work_types": refdata.WORK_TYPES,
        "project_statuses": refdata.PROJECT_STATUSES,
        "test_methods": refdata.TEST_METHODS,
        "severity_levels": refdata.SEVERITY_LEVELS,
        "levels3": refdata.LEVELS3,
        "risk_levels": refdata.RISK_LEVELS,
        "fstec": refdata.DEFAULT_SETTINGS["fstec"],
        "colors": refdata.COLORS,
        "cvss_metrics": _cvss_options(),
        "owasp_top10": refdata.OWASP_TOP10,
        "owasp_wstg": refdata.OWASP_WSTG,
    }


def _cvss_options():
    return {
        "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
        "AC": {"L": "Low", "H": "High"},
        "PR": {"N": "None", "L": "Low", "H": "High"},
        "UI": {"N": "None", "R": "Required"},
        "S": {"U": "Unchanged", "C": "Changed"},
        "C": {"N": "None", "L": "Low", "H": "High"},
        "I": {"N": "None", "L": "Low", "H": "High"},
        "A": {"N": "None", "L": "Low", "H": "High"},
    }


# --------------------------------------------------------------------------
# Projects
# --------------------------------------------------------------------------
def _load_project(db, pid, user, need_write=False):
    p = db.get(models.Project, pid)
    if not p:
        raise HTTPException(404, "Проект не найден")
    if not can_access_project(db, user, p):
        raise HTTPException(403, "Нет доступа к проекту")
    if need_write and p.is_archived:
        raise HTTPException(409, "Проект в архиве: изменения недоступны до восстановления")
    return p


def _can_manage_project(user, p):
    return user.role == "admin" or p.created_by == user.id


def _check_deadline(value):
    value = (value or "").strip()
    if not value:
        return ""
    try:
        date.fromisoformat(value)
    except ValueError:
        raise HTTPException(400, "Дедлайн указывается датой в формате ГГГГ-ММ-ДД") from None
    return value


def _check_status(value):
    if value not in refdata.PROJECT_STATUSES:
        raise HTTPException(400, "Недопустимый статус проекта")
    return value


def _normalize_executor(value):
    value = value if isinstance(value, dict) else {}
    return {"name": str(value.get("name") or "").strip(),
            "requisites": str(value.get("requisites") or "").strip()}


@app.get("/api/projects")
def list_projects(db: Session = Depends(get_db), user: models.User = Depends(current_user)):
    q = db.query(models.Project).order_by(models.Project.updated_at.desc())
    if user.role != "admin":
        ids = {m.project_id for m in db.query(models.ProjectMember).filter_by(user_id=user.id)}
        projects = [p for p in q if p.created_by == user.id or p.reviewer_id == user.id or p.id in ids]
    else:
        projects = q.all()
    result = []
    for p in projects:
        d = serializers.project_dict(p, with_vulns=True, settings_fstec=fstec_settings(db))
        result.append({
            "id": d["id"], "name": d["name"], "client_name": d["client_name"],
            "work_types": d["work_types"], "status": d["status"],
            "deadline": d["deadline"], "deadline_state": d["deadline_state"],
            "deadline_days": d["deadline_days"],
            "is_archived": d["is_archived"], "archived_at": d["archived_at"],
            "updated_at": d["updated_at"], "vuln_count": len(d["vulns"]),
            "created_by": d["created_by"],
            "created_by_name": d["created_by_name"],
            "updated_by_name": d["updated_by_name"],
            "created_at": d["created_at"],
            "counts": d["summary"]["counts"],
        })
    return result


@app.post("/api/projects")
def create_project(data: schemas.ProjectCreate, db: Session = Depends(get_db),
                   user: models.User = Depends(current_user)):
    s = get_all_settings(db)
    work_types = refdata.enabled_work_types(data.work_types)
    if not work_types:
        raise HTTPException(400, "Выберите хотя бы один доступный вид работ")
    p = models.Project(
        name=data.name, client_name=data.client_name,
        deadline=_check_deadline(data.deadline),
        work_types=work_types, test_methods=data.test_methods,
        tech_sites=refdata.DEFAULT_TECH_SITES,
        client_requisites="", created_by=user.id, updated_by=user.id,
        intruders=s.get("intruders", refdata.DEFAULT_INTRUDERS),
        # в проект копируются ВСЕ интерфейсы и весь каталог угроз;
        # интерфейсы редактируются вручную, актуальные угрозы (1.8.3)
        # формируются автоматически из уязвимостей, выбирающих угрозы каталога.
        interfaces=s.get("interfaces", refdata.DEFAULT_INTERFACES),
        threats=refdata.complete_threats(s.get("threats", refdata.DEFAULT_THREATS), _bdu(db)),
        tools=s.get("tools", refdata.DEFAULT_TOOLS),
        executors=[],
        # исполнитель фиксируется в проекте при создании, дальше меняется только здесь
        executor=_normalize_executor(s.get("executor") or {}),
    )
    db.add(p); db.flush()
    audit.log(db, user, p.id, "project", p.id, "create", p.name)
    db.commit(); db.refresh(p)
    return serializers.project_dict(p, settings_fstec=fstec_settings(db))


@app.get("/api/projects/{pid}")
def get_project(pid: int, db: Session = Depends(get_db), user: models.User = Depends(current_user)):
    p = _load_project(db, pid, user)
    return serializers.project_dict(p, settings_fstec=fstec_settings(db))


@app.post("/api/projects/{pid}/archive")
def archive_project(pid: int, db: Session = Depends(get_db),
                    user: models.User = Depends(current_user)):
    """Ручная архивация: проект остаётся доступен для просмотра и отчёта."""
    p = _load_project(db, pid, user)
    if not _can_manage_project(user, p):
        raise HTTPException(403, "Архивировать проект может администратор или его создатель")
    if p.is_archived:
        raise HTTPException(400, "Проект уже в архиве")
    approved = snapshots.latest_approved(db, p.id)
    if not approved:
        raise HTTPException(400, "Сначала утвердите версию отчёта: в архив уходит только утверждённый отчёт")
    p.is_archived = True
    p.archived_at = datetime.utcnow()
    p.status = "done"
    p.archived_snapshot_id = approved.id
    _touch(p, user)
    audit.log(db, user, p.id, "project", p.id, "archive", p.name)
    db.commit(); db.refresh(p)
    return serializers.project_dict(p, settings_fstec=fstec_settings(db))


@app.post("/api/projects/{pid}/unarchive")
def unarchive_project(pid: int, db: Session = Depends(get_db),
                      user: models.User = Depends(current_user)):
    p = _load_project(db, pid, user)
    if not _can_manage_project(user, p):
        raise HTTPException(403, "Возвращать проект из архива может администратор или его создатель")
    if not p.is_archived:
        raise HTTPException(400, "Проект не находится в архиве")
    p.is_archived = False
    p.archived_at = None
    p.archived_snapshot_id = None
    if p.status == "done":
        p.status = "in_progress"
    _touch(p, user)
    audit.log(db, user, p.id, "project", p.id, "unarchive", p.name)
    db.commit(); db.refresh(p)
    return serializers.project_dict(p, settings_fstec=fstec_settings(db))


@app.patch("/api/projects/{pid}")
def update_project(pid: int, data: schemas.ProjectUpdate, db: Session = Depends(get_db),
                   user: models.User = Depends(current_user)):
    p = _load_project(db, pid, user, need_write=True)
    payload = data.model_dump(exclude_unset=True)
    member_ids = payload.pop("member_ids", None)
    reviewer_set = "reviewer_id" in payload
    reviewer_id = payload.pop("reviewer_id", None)
    if reviewer_set and not _can_manage_project(user, p):
        raise HTTPException(403, "Назначать ревьюера может администратор или создатель проекта")
    if reviewer_set and reviewer_id is not None:
        reviewer = db.get(models.User, reviewer_id)
        if not reviewer or not reviewer.is_active:
            raise HTTPException(400, "Ревьюер не найден или отключён")
    if "deadline" in payload:
        payload["deadline"] = _check_deadline(payload["deadline"])
    if "status" in payload:
        payload["status"] = _check_status(payload["status"])
    if "executor" in payload:
        payload["executor"] = _normalize_executor(payload["executor"])
    if "work_types" in payload:
        payload["work_types"] = refdata.enabled_work_types(payload["work_types"])
        if not payload["work_types"]:
            raise HTTPException(400, "Выберите хотя бы один доступный вид работ")
        added = set(payload["work_types"]) - set(p.work_types or [])
        if added and "interfaces" not in payload:
            payload["interfaces"] = _tag_interfaces(p.interfaces or [], added)
    changed = [k for k, v in payload.items() if getattr(p, k) != v]
    for k, v in payload.items():
        setattr(p, k, v)
    if reviewer_set and p.reviewer_id != reviewer_id:
        p.reviewer_id = reviewer_id
        changed.append("reviewer_id")
    if member_ids is not None and (user.role == "admin" or p.created_by == user.id):
        old = {m.user_id for m in p.members}
        if old != set(member_ids):
            changed.append("member_ids")
        db.query(models.ProjectMember).filter_by(project_id=p.id).delete()
        for mid in member_ids:
            db.add(models.ProjectMember(project_id=p.id, user_id=mid))
    if changed:
        _touch(p, user)
        audit.log(db, user, p.id, "project", p.id, "update", p.name, changed)
    db.commit(); db.refresh(p)
    return serializers.project_dict(p, settings_fstec=fstec_settings(db))


def _tag_interfaces(interfaces, added_work_types):
    """При добавлении вида работ в проект отмечает его у интерфейсов проекта,
    которые относятся к нему в каталоге по умолчанию (по коду интерфейса)."""
    defaults = {i["code"]: set(i.get("work_types") or []) for i in refdata.DEFAULT_INTERFACES}
    out = []
    for i in interfaces:
        i = dict(i)
        wts = list(i.get("work_types") or [])
        for wt in added_work_types:
            if wt in defaults.get(i.get("code"), set()) and wt not in wts:
                wts.append(wt)
        if i.get("work_types") is not None or wts:
            i["work_types"] = wts
        out.append(i)
    return out


def _touch(p, user):
    """Отмечает, кто и когда последним менял проект (в том числе его уязвимости)."""
    p.updated_by = user.id
    p.updated_at = datetime.utcnow()


@app.post("/api/projects/{pid}/threats/complete")
def complete_project_threats(pid: int, db: Session = Depends(get_db),
                             user: models.User = Depends(current_user)):
    """Дополняет каталог угроз проекта всеми угрозами БДУ, которых в нём нет."""
    p = _load_project(db, pid, user, need_write=True)
    before = p.threats or []
    p.threats = refdata.complete_threats(before, _bdu(db))
    added = len(p.threats) - len(before)
    if p.threats != before:
        _touch(p, user)
        audit.log(db, user, p.id, "project", p.id, "update", p.name, ["threats"])
    db.commit(); db.refresh(p)
    out = serializers.project_dict(p, settings_fstec=fstec_settings(db))
    out["threats_added"] = added
    return out


@app.get("/api/projects/{pid}/history")
def project_history(pid: int, limit: int = 300, db: Session = Depends(get_db),
                    user: models.User = Depends(current_user)):
    _load_project(db, pid, user)
    q = (db.query(models.AuditEntry).filter_by(project_id=pid)
         .order_by(models.AuditEntry.at.desc(), models.AuditEntry.id.desc()).limit(min(limit, 1000)))
    return [audit.entry_dict(e) for e in q]


def _remove_upload_files(filenames):
    """Удаляет файлы скриншотов с диска (после удаления записей из БД)."""
    for fname in filenames:
        try:
            os.remove(os.path.join(UPLOAD_DIR, fname))
        except OSError:
            pass


@app.delete("/api/projects/{pid}")
def delete_project(pid: int, db: Session = Depends(get_db), user: models.User = Depends(current_user)):
    p = _load_project(db, pid, user)
    if user.role != "admin" and p.created_by != user.id:
        raise HTTPException(403, "Удалять проект может администратор или его создатель")
    files = [im.filename for v in p.vulns for im in v.images] + [im.filename for im in p.images]
    vulns = len(p.vulns)
    db.delete(p); db.commit()
    # файлы удаляются только после успешного удаления записей
    _remove_upload_files(files)
    snapshots.delete_project_files(pid)
    return {"ok": True, "deleted": {"vulns": vulns, "images": len(files)}}


# --------------------------------------------------------------------------
# Версии отчёта
# --------------------------------------------------------------------------
def _load_snapshot(db, sid, user, need_write=False):
    s = db.get(models.ReportSnapshot, sid)
    if not s:
        raise HTTPException(404, "Версия отчёта не найдена")
    p = _load_project(db, s.project_id, user, need_write=need_write)
    return s, p


def _is_reviewer(user, p):
    return p.reviewer_id is not None and p.reviewer_id == user.id


def _can_review(user, p):
    return _can_manage_project(user, p) or _is_reviewer(user, p)


def _snapshot_audit(db, user, s, action, fields=None):
    audit.log(db, user, s.project_id, "snapshot", s.id, action, f"Версия {s.version}", fields)


def _snapshot_payload(db, p):
    return serializers.project_dict(p, with_vulns=True, settings_fstec=fstec_settings(db))


@app.get("/api/projects/{pid}/reviewers")
def project_reviewers(pid: int, db: Session = Depends(get_db),
                      user: models.User = Depends(current_user)):
    """Кандидаты в ревьюеры: активные пользователи. Доступно создателю и админу."""
    p = _load_project(db, pid, user)
    if not _can_manage_project(user, p):
        raise HTTPException(403, "Список ревьюеров доступен создателю проекта")
    users = (db.query(models.User).filter_by(is_active=True)
             .order_by(models.User.full_name).all())
    return [{"id": u.id, "full_name": u.short_name, "role": u.role} for u in users]


@app.get("/api/projects/{pid}/readiness")
def project_readiness(pid: int, db: Session = Depends(get_db),
                      user: models.User = Depends(current_user)):
    p = _load_project(db, pid, user)
    return readiness.evaluate(_snapshot_payload(db, p), get_all_settings(db))


@app.post("/api/projects/{pid}/snapshots")
def create_report_snapshot(pid: int, data: schemas.SnapshotCreate,
                           db: Session = Depends(get_db),
                           user: models.User = Depends(current_user)):
    """Зафиксировать текущее состояние проекта как версию отчёта (DOCX в версии)."""
    p = _load_project(db, pid, user, need_write=True)
    payload = _snapshot_payload(db, p)
    settings = get_all_settings(db)
    s = snapshots.create_snapshot(db, user, p, payload, settings, data.comment)
    _touch(p, user)
    _snapshot_audit(db, user, s, "create")
    db.commit(); db.refresh(s)
    return snapshots.snapshot_dict(s, with_payload=True, with_checks=True)


@app.get("/api/projects/{pid}/snapshots")
def list_report_snapshots(pid: int, db: Session = Depends(get_db),
                          user: models.User = Depends(current_user)):
    _load_project(db, pid, user)
    rows = (db.query(models.ReportSnapshot).filter_by(project_id=pid)
            .order_by(models.ReportSnapshot.version.desc()).all())
    return [snapshots.snapshot_dict(s) for s in rows]


@app.get("/api/snapshots/{sid}")
def get_report_snapshot(sid: int, db: Session = Depends(get_db),
                        user: models.User = Depends(current_user)):
    s, _ = _load_snapshot(db, sid, user)
    return snapshots.snapshot_dict(s, with_payload=True, with_checks=True)


@app.patch("/api/snapshots/{sid}")
def update_report_snapshot(sid: int, data: schemas.SnapshotUpdate,
                           db: Session = Depends(get_db),
                           user: models.User = Depends(current_user)):
    """Комментарии и переходы draft → review → approved → sent."""
    s, p = _load_snapshot(db, sid, user, need_write=True)
    payload = data.model_dump(exclude_unset=True)
    new_status = payload.pop("status", None)
    changed = []
    if "comment" in payload:
        if not (_can_manage_project(user, p) or s.created_by == user.id):
            raise HTTPException(403, "Комментарий может менять автор версии")
        if s.status in ("approved", "sent"):
            raise HTTPException(400, "Утверждённую версию нельзя редактировать")
        s.comment = payload["comment"] or ""
        changed.append("comment")
    if "review_comment" in payload:
        if s.status in ("approved", "sent"):
            raise HTTPException(400, "Утверждённую версию нельзя редактировать")
        if not _can_review(user, p):
            raise HTTPException(403, "Комментарий проверки может оставить ревьюер")
        s.review_comment = payload["review_comment"] or ""
        changed.append("review_comment")
    if changed:
        _snapshot_audit(db, user, s, "update", changed)

    if new_status:
        if new_status == "review":
            if s.status != "draft":
                raise HTTPException(400, "На проверку отправляется только черновик")
            s.status = "review"
            _snapshot_audit(db, user, s, "submit")
        elif new_status == "draft":
            if s.status != "review":
                raise HTTPException(400, "Вернуть в черновик можно только версию на проверке")
            if not _can_review(user, p):
                raise HTTPException(403, "Вернуть версию в работу может ревьюер")
            s.status = "draft"
            _snapshot_audit(db, user, s, "return")
        elif new_status == "approved":
            if s.status != "review":
                raise HTTPException(400, "Утверждать можно только версию на проверке")
            if not _can_review(user, p):
                raise HTTPException(403, "Утверждает ревьюер проекта или администратор")
            s.checks = readiness.evaluate(s.payload, s.settings)
            if not s.checks.get("ready"):
                errors = [c["message"] for c in s.checks.get("checks", []) if c["level"] == "error"]
                raise HTTPException(400, "Версия не готова: " + "; ".join(errors[:3]))
            s.status = "approved"
            s.approved_by = user.id
            s.approved_at = datetime.utcnow()
            _snapshot_audit(db, user, s, "approve")
        elif new_status == "sent":
            if s.status != "approved":
                raise HTTPException(400, "Отправить можно только утверждённую версию")
            if not _can_review(user, p):
                raise HTTPException(403, "Отметить отправку может ревьюер или администратор")
            s.status = "sent"
            s.sent_at = datetime.utcnow()
            _snapshot_audit(db, user, s, "send")
        else:
            raise HTTPException(400, "Недопустимый статус версии")
    db.commit(); db.refresh(s)
    return snapshots.snapshot_dict(s, with_payload=True, with_checks=True)


@app.post("/api/snapshots/{sid}/comments")
def add_snapshot_comment(sid: int, data: schemas.SnapshotCommentIn,
                         db: Session = Depends(get_db),
                         user: models.User = Depends(current_user)):
    """Комментарий ревьюера к версии, разделу или конкретной находке."""
    s, p = _load_snapshot(db, sid, user, need_write=True)
    if s.status in ("approved", "sent"):
        raise HTTPException(400, "Утверждённую версию нельзя комментировать")
    body = (data.body or "").strip()
    if not body:
        raise HTTPException(400, "Комментарий пуст")
    target_type = data.target_type or "section"
    if target_type not in ("project", "section", "vuln"):
        raise HTTPException(400, "Неизвестный объект комментария")
    target_id = None
    target_title = (data.target_title or "").strip()
    if target_type == "vuln":
        vuln = next((v for v in (s.payload or {}).get("vulns", [])
                     if v.get("id") == data.target_id), None)
        if not vuln:
            raise HTTPException(400, "Находка не найдена в версии")
        target_id = vuln["id"]
        target_title = target_title or vuln.get("title", "")
    elif target_type == "section":
        if not target_title:
            raise HTTPException(400, "Укажите раздел")
    else:
        target_title = "Проект"

    comment = {
        "id": uuid.uuid4().hex[:12],
        "target_type": target_type,
        "target_id": target_id,
        "target_title": target_title,
        "body": body,
        "author_id": user.id,
        "author_name": user.short_name,
        "created_at": datetime.utcnow().isoformat(),
    }
    s.comments = list(s.comments or []) + [comment]
    _snapshot_audit(db, user, s, "comment", [target_title])
    db.commit(); db.refresh(s)
    return snapshots.snapshot_dict(s, with_payload=True, with_checks=True)


@app.delete("/api/snapshots/{sid}/comments/{cid}")
def delete_snapshot_comment(sid: int, cid: str, db: Session = Depends(get_db),
                            user: models.User = Depends(current_user)):
    s, p = _load_snapshot(db, sid, user, need_write=True)
    if s.status in ("approved", "sent"):
        raise HTTPException(400, "Утверждённую версию нельзя редактировать")
    comments = list(s.comments or [])
    comment = next((c for c in comments if c.get("id") == cid), None)
    if not comment:
        raise HTTPException(404, "Комментарий не найден")
    if comment.get("author_id") != user.id and not _can_review(user, p):
        raise HTTPException(403, "Удалить комментарий может автор или ревьюер")
    s.comments = [c for c in comments if c.get("id") != cid]
    _snapshot_audit(db, user, s, "uncomment", [comment.get("target_title", "")])
    db.commit(); db.refresh(s)
    return snapshots.snapshot_dict(s, with_payload=True, with_checks=True)


@app.delete("/api/snapshots/{sid}")
def delete_report_snapshot(sid: int, db: Session = Depends(get_db),
                           user: models.User = Depends(current_user)):
    s, p = _load_snapshot(db, sid, user, need_write=True)
    if s.status != "draft":
        raise HTTPException(400, "Удалить можно только черновик версии")
    if not (_can_manage_project(user, p) or s.created_by == user.id):
        raise HTTPException(403, "Удалять черновик может автор или создатель проекта")
    _snapshot_audit(db, user, s, "delete")
    db.delete(s); db.commit()
    snapshots.delete_snapshot_files(s)
    return {"ok": True}


@app.get("/api/snapshots/{sid}/report")
def download_report_snapshot(sid: int, db: Session = Depends(get_db),
                             user: models.User = Depends(current_user)):
    s, _ = _load_snapshot(db, sid, user)
    path = os.path.join(UPLOAD_DIR, s.docx_path) if s.docx_path else ""
    if not path or not os.path.isfile(path):
        raise HTTPException(404, "Файл версии не найден")
    fname = f"Отчет_v{s.version}_{s.project.client_name or s.project.name or 'pentest'}".replace(" ", "_")[:80] + ".docx"
    headers = {"Content-Disposition": f"attachment; filename*=UTF-8''{quote(fname)}"}
    return FileResponse(path, headers=headers,
                        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document")


@app.get("/api/snapshots/{sid}/pdf")
def download_pdf_snapshot(sid: int, db: Session = Depends(get_db),
                          user: models.User = Depends(current_user)):
    s, _ = _load_snapshot(db, sid, user)
    path = os.path.join(UPLOAD_DIR, s.pdf_path) if s.pdf_path else ""
    if not path or not os.path.isfile(path):
        raise HTTPException(404, "PDF для этой версии не создан")
    fname = f"Отчет_v{s.version}_{s.project.client_name or s.project.name or 'pentest'}".replace(" ", "_")[:80] + ".pdf"
    headers = {"Content-Disposition": f"attachment; filename*=UTF-8''{quote(fname)}"}
    return FileResponse(path, headers=headers, media_type="application/pdf")


@app.get("/api/snapshots/{sid}/images/{key}")
def snapshot_image(sid: int, key: str, db: Session = Depends(get_db),
                   user: models.User = Depends(current_user)):
    """Копия изображения, зафиксированная вместе с версией отчёта."""
    s, _ = _load_snapshot(db, sid, user)
    fname = (s.files or {}).get(key)
    if not fname:
        raise HTTPException(404, "Не найдено")
    path = os.path.join(snapshots.snapshot_dir(s.project_id, s.version), fname)
    if not os.path.isfile(path):
        raise HTTPException(404, "Файл отсутствует")
    return FileResponse(path)


@app.get("/api/snapshots/{sid}/diff")
def diff_report_snapshots(sid: int, against: int = None, db: Session = Depends(get_db),
                          user: models.User = Depends(current_user)):
    s, _ = _load_snapshot(db, sid, user)
    base = None
    if against:
        base = (db.query(models.ReportSnapshot)
                .filter(models.ReportSnapshot.project_id == s.project_id,
                        models.ReportSnapshot.version == against).first())
        if not base:
            raise HTTPException(400, "Версия для сравнения не найдена")
    else:
        base = (db.query(models.ReportSnapshot)
                .filter(models.ReportSnapshot.project_id == s.project_id,
                        models.ReportSnapshot.version < s.version)
                .order_by(models.ReportSnapshot.version.desc()).first())
    if not base:
        return {"from": None, "to": s.version, "project": [],
                "findings": {"added": [], "removed": [], "changed": []}}
    d = snapshots.diff_payload(base.payload or {}, s.payload or {})
    d["from"] = base.version
    d["to"] = s.version
    return d


# --------------------------------------------------------------------------
# Библиотека находок
# --------------------------------------------------------------------------
@app.get("/api/templates")
def list_templates(q: str = "", tag: str = "", db: Session = Depends(get_db),
                   user: models.User = Depends(current_user)):
    rows = db.query(models.FindingTemplate).order_by(models.FindingTemplate.title).all()
    needle = (q or "").strip().lower()
    if needle:
        rows = [t for t in rows if needle in (t.title or "").lower()
                or needle in (t.description or "").lower()
                or needle in (t.category or "").lower()]
    if tag:
        rows = [t for t in rows if tag in (t.tags or [])]
    return [template_lib.template_dict(t) for t in rows]


@app.post("/api/templates")
def create_template(data: schemas.TemplateCreate, db: Session = Depends(get_db),
                    user: models.User = Depends(current_user)):
    title = (data.title or "").strip()
    if not title:
        raise HTTPException(400, "У шаблона должно быть название")
    t = models.FindingTemplate(created_by=user.id, **{**data.model_dump(), "title": title})
    db.add(t); db.commit(); db.refresh(t)
    return template_lib.template_dict(t)


@app.get("/api/templates/{tid}")
def get_template(tid: int, db: Session = Depends(get_db),
                 user: models.User = Depends(current_user)):
    t = db.get(models.FindingTemplate, tid)
    if not t:
        raise HTTPException(404, "Шаблон не найден")
    return template_lib.template_dict(t)


@app.patch("/api/templates/{tid}")
def update_template(tid: int, data: schemas.TemplateUpdate, db: Session = Depends(get_db),
                    user: models.User = Depends(current_user)):
    t = db.get(models.FindingTemplate, tid)
    if not t:
        raise HTTPException(404, "Шаблон не найден")
    if user.role != "admin" and t.created_by != user.id:
        raise HTTPException(403, "Изменять шаблон может автор или администратор")
    payload = data.model_dump(exclude_unset=True)
    if "title" in payload:
        payload["title"] = (payload["title"] or "").strip()
        if not payload["title"]:
            raise HTTPException(400, "У шаблона должно быть название")
    for k, v in payload.items():
        setattr(t, k, v)
    db.commit(); db.refresh(t)
    return template_lib.template_dict(t)


@app.delete("/api/templates/{tid}")
def delete_template(tid: int, db: Session = Depends(get_db),
                    user: models.User = Depends(current_user)):
    t = db.get(models.FindingTemplate, tid)
    if not t:
        raise HTTPException(404, "Шаблон не найден")
    if user.role != "admin" and t.created_by != user.id:
        raise HTTPException(403, "Удалять шаблон может автор или администратор")
    db.delete(t); db.commit()
    return {"ok": True}


@app.post("/api/projects/{pid}/vulns/from-template")
def add_vuln_from_template(pid: int, data: schemas.VulnFromTemplate,
                           db: Session = Depends(get_db),
                           user: models.User = Depends(current_user)):
    """Вставка шаблона в проект: значения копируются, связь с шаблоном не хранится."""
    p = _load_project(db, pid, user, need_write=True)
    t = db.get(models.FindingTemplate, data.template_id)
    if not t:
        raise HTTPException(404, "Шаблон не найден")
    work_types = refdata.enabled_work_types([data.work_type])
    if not work_types:
        raise HTTPException(400, "Этот вид работ отключён")
    wt = work_types[0]
    n = db.query(models.Vulnerability).filter_by(project_id=pid, work_type=wt).count()
    fields = template_lib.vuln_fields_from_template(t)
    v = models.Vulnerability(project_id=pid, work_type=wt, order_index=n,
                             created_by=user.id, updated_by=user.id, **fields)
    db.add(v); db.flush()
    _touch(p, user)
    audit.log(db, user, pid, "vuln", v.id, "create", v.title, ["из библиотеки"])
    db.commit(); db.refresh(v)
    return serializers.vuln_dict(v, fstec_settings(db))


@app.post("/api/vulns/{vid}/save-as-template")
def save_vuln_as_template(vid: int, data: schemas.SaveAsTemplate,
                          db: Session = Depends(get_db),
                          user: models.User = Depends(current_user)):
    v = db.get(models.Vulnerability, vid)
    if not v:
        raise HTTPException(404, "Уязвимость не найдена")
    _load_project(db, v.project_id, user, need_write=True)
    fields = template_lib.template_from_vuln(v, data.title)
    if not fields["title"]:
        raise HTTPException(400, "Сначала заполните название находки")
    t = models.FindingTemplate(created_by=user.id, **fields)
    db.add(t); db.commit(); db.refresh(t)
    return template_lib.template_dict(t)


# --------------------------------------------------------------------------
# Vulnerabilities
# --------------------------------------------------------------------------
@app.post("/api/projects/{pid}/vulns")
def add_vuln(pid: int, data: schemas.VulnCreate, db: Session = Depends(get_db),
             user: models.User = Depends(current_user)):
    p = _load_project(db, pid, user, need_write=True)
    n = db.query(models.Vulnerability).filter_by(project_id=pid, work_type=data.work_type).count()
    v = models.Vulnerability(project_id=pid, order_index=n, created_by=user.id, updated_by=user.id,
                             **data.model_dump())
    db.add(v); db.flush()
    _touch(p, user)
    audit.log(db, user, pid, "vuln", v.id, "create", v.title)
    db.commit(); db.refresh(v)
    return serializers.vuln_dict(v, fstec_settings(db))


@app.put("/api/projects/{pid}/vulns/order")
def reorder_vulns(pid: int, data: schemas.VulnReorder, db: Session = Depends(get_db),
                  user: models.User = Depends(current_user)):
    """Задать ручной порядок уязвимостей вида работ (drag-and-drop).

    Проставляет order_index по позиции в списке и переводит вид работ в режим
    ручной сортировки (vuln_sort[work_type] = "manual")."""
    p = _load_project(db, pid, user, need_write=True)
    vulns = {v.id: v for v in p.vulns if v.work_type == data.work_type}
    for i, vid in enumerate(data.order):
        v = vulns.get(vid)
        if v is not None:
            v.order_index = i
    # хвост (id не из списка) — сохраняем после переданных
    tail = [v for vid, v in vulns.items() if vid not in set(data.order)]
    for j, v in enumerate(sorted(tail, key=lambda x: x.order_index), start=len(data.order)):
        v.order_index = j
    sort = dict(p.vuln_sort or {})
    sort[data.work_type] = "manual"
    p.vuln_sort = sort
    _touch(p, user)
    audit.log(db, user, pid, "project", pid, "update", p.name, ["vuln_sort"])
    db.commit()
    return serializers.project_dict(p, with_vulns=True, settings_fstec=fstec_settings(db))


@app.patch("/api/vulns/{vid}")
def update_vuln(vid: int, data: schemas.VulnUpdate, db: Session = Depends(get_db),
                user: models.User = Depends(current_user)):
    v = db.get(models.Vulnerability, vid)
    if not v:
        raise HTTPException(404, "Уязвимость не найдена")
    p = _load_project(db, v.project_id, user, need_write=True)
    payload = data.model_dump(exclude_unset=True)
    changed = [k for k, val in payload.items() if getattr(v, k) != val]
    for k, val in payload.items():
        setattr(v, k, val)
    if changed:
        _vuln_changed(db, p, v, user, changed)
    db.commit(); db.refresh(v)
    out = serializers.vuln_dict(v, fstec_settings(db))
    out["auto_threat_codes"] = scoring.auto_threat_codes(out, v.project.threats or [])
    return out


def _vuln_changed(db, p, v, user, fields):
    v.updated_by = user.id
    v.updated_at = datetime.utcnow()
    _touch(p, user)
    audit.log(db, user, p.id, "vuln", v.id, "update", v.title, fields)


@app.delete("/api/vulns/{vid}")
def delete_vuln(vid: int, db: Session = Depends(get_db), user: models.User = Depends(current_user)):
    v = db.get(models.Vulnerability, vid)
    if not v:
        raise HTTPException(404, "Не найдено")
    p = _load_project(db, v.project_id, user, need_write=True)
    files = [im.filename for im in v.images]
    _touch(p, user)
    audit.log(db, user, p.id, "vuln", v.id, "delete", v.title)
    db.delete(v); db.commit()
    _remove_upload_files(files)
    return {"ok": True}


# --------------------------------------------------------------------------
# Images
# --------------------------------------------------------------------------
def _save_upload(file):
    ext = os.path.splitext(file.filename or "")[1].lower() or ".png"
    if ext not in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"):
        raise HTTPException(400, "Недопустимый тип файла")
    fname = f"{uuid.uuid4().hex}{ext}"
    with open(os.path.join(UPLOAD_DIR, fname), "wb") as f:
        f.write(file.file.read())
    return fname


@app.post("/api/vulns/{vid}/images")
def upload_image(vid: int, block: str = Form("poc"), caption: str = Form(""),
                 file: UploadFile = File(...), db: Session = Depends(get_db),
                 user: models.User = Depends(current_user)):
    v = db.get(models.Vulnerability, vid)
    if not v:
        raise HTTPException(404, "Не найдено")
    p = _load_project(db, v.project_id, user, need_write=True)
    fname = _save_upload(file)
    n = db.query(models.VulnImage).filter_by(vuln_id=vid, block=block).count()
    im = models.VulnImage(vuln_id=vid, filename=fname, orig_name=file.filename,
                          caption=caption, block=block, order_index=n)
    db.add(im)
    _vuln_changed(db, p, v, user, ["images_" + block])
    db.commit(); db.refresh(im)
    return {"id": im.id, "caption": im.caption, "block": im.block,
            "order_index": im.order_index, "url": f"/api/images/{im.id}"}


@app.get("/api/images/{iid}")
def get_image(iid: int, db: Session = Depends(get_db)):
    im = db.get(models.VulnImage, iid)
    if not im:
        raise HTTPException(404, "Не найдено")
    path = os.path.join(UPLOAD_DIR, im.filename)
    if not os.path.exists(path):
        raise HTTPException(404, "Файл отсутствует")
    return FileResponse(path)


@app.patch("/api/images/{iid}")
def update_image(iid: int, caption: str = Form(None), order_index: int = Form(None),
                 db: Session = Depends(get_db), user: models.User = Depends(current_user)):
    im = db.get(models.VulnImage, iid)
    if not im:
        raise HTTPException(404, "Не найдено")
    v = db.get(models.Vulnerability, im.vuln_id)
    p = _load_project(db, v.project_id, user, need_write=True)
    if caption is not None: im.caption = caption
    if order_index is not None: im.order_index = order_index
    _vuln_changed(db, p, v, user, ["images_" + (im.block or "poc")])
    db.commit()
    return {"ok": True}


@app.delete("/api/images/{iid}")
def delete_image(iid: int, db: Session = Depends(get_db), user: models.User = Depends(current_user)):
    im = db.get(models.VulnImage, iid)
    if not im:
        raise HTTPException(404, "Не найдено")
    v = db.get(models.Vulnerability, im.vuln_id)
    p = _load_project(db, v.project_id, user, need_write=True)
    _vuln_changed(db, p, v, user, ["images_" + (im.block or "poc")])
    db.delete(im); db.commit()
    _remove_upload_files([im.filename])
    return {"ok": True}


# --------------------------------------------------------------------------
# Изображения разделов проекта (сценарии социотехнического тестирования)
# --------------------------------------------------------------------------
def _project_image_dict(im):
    return {"id": im.id, "section": im.section, "caption": im.caption,
            "order_index": im.order_index, "url": f"/api/project-images/{im.id}"}


@app.post("/api/projects/{pid}/images")
def upload_project_image(pid: int, section: str = Form(...), caption: str = Form(""),
                         file: UploadFile = File(...), db: Session = Depends(get_db),
                         user: models.User = Depends(current_user)):
    p = _load_project(db, pid, user, need_write=True)
    fname = _save_upload(file)
    n = db.query(models.ProjectImage).filter_by(project_id=pid, section=section).count()
    im = models.ProjectImage(project_id=pid, section=section, filename=fname, orig_name=file.filename,
                             caption=caption, order_index=n, created_by=user.id)
    db.add(im)
    _touch(p, user)
    audit.log(db, user, pid, "project", pid, "update", p.name, ["social_images"])
    db.commit(); db.refresh(im)
    return _project_image_dict(im)


@app.get("/api/project-images/{iid}")
def get_project_image(iid: int, db: Session = Depends(get_db)):
    im = db.get(models.ProjectImage, iid)
    path = os.path.join(UPLOAD_DIR, im.filename) if im else ""
    if not im or not os.path.exists(path):
        raise HTTPException(404, "Не найдено")
    return FileResponse(path)


@app.patch("/api/project-images/{iid}")
def update_project_image(iid: int, caption: str = Form(None), db: Session = Depends(get_db),
                         user: models.User = Depends(current_user)):
    im = db.get(models.ProjectImage, iid)
    if not im:
        raise HTTPException(404, "Не найдено")
    p = _load_project(db, im.project_id, user, need_write=True)
    if caption is not None:
        im.caption = caption
    _touch(p, user)
    audit.log(db, user, p.id, "project", p.id, "update", p.name, ["social_images"])
    db.commit()
    return {"ok": True}


@app.delete("/api/project-images/{iid}")
def delete_project_image(iid: int, db: Session = Depends(get_db), user: models.User = Depends(current_user)):
    im = db.get(models.ProjectImage, iid)
    if not im:
        raise HTTPException(404, "Не найдено")
    p = _load_project(db, im.project_id, user, need_write=True)
    _touch(p, user)
    audit.log(db, user, p.id, "project", p.id, "update", p.name, ["social_images"])
    db.delete(im); db.commit()
    _remove_upload_files([im.filename])
    return {"ok": True}


# --------------------------------------------------------------------------
# Генерация отчёта DOCX
# --------------------------------------------------------------------------
@app.get("/api/projects/{pid}/report")
def generate_report(pid: int, db: Session = Depends(get_db), user: models.User = Depends(current_user)):
    p = _load_project(db, pid, user)
    data = serializers.project_dict(p, settings_fstec=fstec_settings(db))
    settings = get_all_settings(db)
    # карта id изображения -> имя файла на диске (имена не отдаются в API)
    img_map = {im.id: im.filename
               for v in p.vulns for im in v.images}
    img_map.update({f"p{im.id}": im.filename for im in p.images})
    buffer = build_report(data, settings, UPLOAD_DIR, img_map)
    fname = f"Отчет_{(p.client_name or p.name or 'pentest')}".replace(" ", "_")[:80] + ".docx"
    headers = {"Content-Disposition": f"attachment; filename*=UTF-8''{quote(fname)}"}
    return StreamingResponse(
        buffer,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers=headers,
    )
