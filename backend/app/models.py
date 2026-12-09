from datetime import datetime
from sqlalchemy import (
    Column, Integer, String, Text, DateTime, ForeignKey, JSON, Boolean, Float,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship
from .db import Base


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    login = Column(String(128), unique=True, nullable=False, index=True)
    full_name = Column(String(256), default="")            # «Фамилия Имя Отчество», собирается из частей
    last_name = Column(String(128), default="")
    first_name = Column(String(128), default="")
    middle_name = Column(String(128), default="")
    position = Column(String(256), default="")
    password_hash = Column(String(256), nullable=False)
    role = Column(String(32), nullable=False, default="executor")  # admin | executor
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    def compose_full_name(self):
        parts = [self.last_name, self.first_name, self.middle_name]
        self.full_name = " ".join(x.strip() for x in parts if x and x.strip())

    @property
    def short_name(self):
        """«Иванов И. И.» — для отметок об авторе изменений."""
        if self.last_name:
            initials = " ".join(f"{x.strip()[0]}." for x in (self.first_name, self.middle_name) if x and x.strip())
            return f"{self.last_name} {initials}".strip()
        return self.full_name or self.login


class Setting(Base):
    __tablename__ = "settings"
    key = Column(String(64), primary_key=True)
    value = Column(JSON, nullable=False)


class Project(Base):
    __tablename__ = "projects"
    id = Column(Integer, primary_key=True)
    name = Column(String(512), nullable=False)
    client_name = Column(String(512), default="")          # АО «...»
    client_requisites = Column(Text, default="")
    object_description = Column(Text, default="")          # 1.1
    test_methods = Column(JSON, default=list)              # ["black","grey"]
    work_types = Column(JSON, default=list)                # ["external","internal"]
    period_from = Column(String(32), default="")
    period_to = Column(String(32), default="")
    tech_sites = Column(Text, default="")                  # 1.3
    status = Column(String(32), default="draft")           # draft | in_progress | done
    # копии справочников на момент создания проекта (редактируемы в проекте)
    intruders = Column(JSON, default=list)
    interfaces = Column(JSON, default=list)
    threats = Column(JSON, default=list)
    tools = Column(JSON, default=list)
    executors = Column(JSON, default=list)                 # [{org,position,name}]
    # Приложение 1: {"ips": [{address, description}], "fqdns": [{name, description}],
    #                "segments": [{segment, purpose}]}
    scope = Column(JSON, default=dict)
    approvals = Column(JSON, default=list)                 # лист согласования [{side,org,position,name,date}]
    security_notes = Column(JSON, default=dict)            # 1.4.x: {work_type: {"advantages": [str]}}
    # социотехническое тестирование: {"scenarios": [...], "targets": [...], "preparation": str,
    #                                 "recommendations": str}
    social = Column(JSON, default=dict)
    # тестирование отказа в обслуживании: {"intro": str, "stages": [{id,host,start,end,
    #   duration,method,power,outcome,description,result}], "recommendations": str}
    dos = Column(JSON, default=dict)
    # анализ защищённости беспроводных сетей: {"intro": str, "networks": [{id,ssid,protocol,note}],
    #   "survey": str, "results": [{id,title,outcome,description}], "recommendations": str}
    wireless = Column(JSON, default=dict)
    # режим сортировки уязвимостей по видам работ: {work_type: "auto"|"manual"}.
    # auto (по умолчанию) — по уровню риска; manual — порядок задан перетаскиванием.
    vuln_sort = Column(JSON, default=dict)
    # срок сдачи проекта (ISO-дата) и признак ручной архивации
    deadline = Column(String(10), default="")
    is_archived = Column(Boolean, default=False, nullable=False, index=True)
    archived_at = Column(DateTime)
    # организация-исполнитель и её реквизиты для раздела 1.6 этого проекта
    executor = Column(JSON, default=dict)
    # ревьюер проекта: утверждает версии отчёта (может быть не назначен)
    reviewer_id = Column(Integer, ForeignKey("users.id"))
    # версия отчёта, зафиксированная при архивации (без FK: таблица создаётся позже)
    archived_snapshot_id = Column(Integer)
    created_by = Column(Integer, ForeignKey("users.id"))
    updated_by = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    creator = relationship("User", foreign_keys=[created_by])
    updater = relationship("User", foreign_keys=[updated_by])
    reviewer = relationship("User", foreign_keys=[reviewer_id])
    vulns = relationship("Vulnerability", back_populates="project",
                         cascade="all, delete-orphan")
    members = relationship("ProjectMember", cascade="all, delete-orphan")
    images = relationship("ProjectImage", cascade="all, delete-orphan",
                          order_by="ProjectImage.order_index")
    snapshots = relationship("ReportSnapshot", back_populates="project",
                             cascade="all, delete-orphan",
                             order_by="desc(ReportSnapshot.version)")


class ProjectMember(Base):
    """Доступ исполнителя к проекту (админ видит всё)."""
    __tablename__ = "project_members"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"))
    user_id = Column(Integer, ForeignKey("users.id"))


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"))
    work_type = Column(String(32), nullable=False)         # external | internal
    order_index = Column(Integer, default=0)
    # ---- поля карточки (ввод) ----
    title = Column(String(1024), default="")
    description = Column(Text, default="")
    scope = Column(Text, default="")                       # Границы
    tools = Column(String(1024), default="")               # Инструменты
    detected_at = Column(String(64), default="")           # Время обнаружения
    cvss_vector = Column(String(256), default="")          # AV:N/AC:L/...
    intruder_models = Column(String(128), default="")      # Н1, Н2
    threat_codes = Column(JSON, default=list)              # ["У-01", ...] угрозы БДУ, реализуемые уязвимостью
    interface_codes = Column(JSON, default=list)           # ["И-01", ...] интерфейсы воздействия
    availability = Column(String(32), default="")          # для вероятности
    ease = Column(String(32), default="")                  # простота эксплуатации
    # показатели методики ФСТЭК (ключи из refdata)
    fstec_k = Column(String(32), default="")
    fstec_l = Column(String(32), default="")
    fstec_p = Column(String(32), default="")
    fstec_e = Column(String(32), default="")
    fstec_h = Column(String(32), default="")
    poc = Column(Text, default="")
    exploitation_result = Column(Text, default="")
    recommendations = Column(Text, default="")
    owasp = Column(String(16), default="")                 # категория OWASP Top 10 (веб-приложения)
    wstg = Column(String(16), default="")                  # категория OWASP WSTG (веб-приложения)
    created_by = Column(Integer, ForeignKey("users.id"))
    updated_by = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    creator = relationship("User", foreign_keys=[created_by])
    updater = relationship("User", foreign_keys=[updated_by])
    project = relationship("Project", back_populates="vulns")
    images = relationship("VulnImage", back_populates="vuln",
                          cascade="all, delete-orphan", order_by="VulnImage.order_index")


class VulnImage(Base):
    __tablename__ = "vuln_images"
    id = Column(Integer, primary_key=True)
    vuln_id = Column(Integer, ForeignKey("vulnerabilities.id", ondelete="CASCADE"))
    filename = Column(String(512))                         # на диске
    orig_name = Column(String(512))
    caption = Column(String(1024), default="")             # «Рисунок X – ...»
    block = Column(String(32), default="poc")              # poc | result
    order_index = Column(Integer, default=0)

    vuln = relationship("Vulnerability", back_populates="images")


class ProjectImage(Base):
    """Изображение раздела проекта, не привязанное к уязвимости
    (например, сценарий социотехнического тестирования)."""
    __tablename__ = "project_images"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"))
    section = Column(String(128), nullable=False)          # social:<id сценария>
    filename = Column(String(512))
    orig_name = Column(String(512))
    caption = Column(String(1024), default="")
    order_index = Column(Integer, default=0)
    created_by = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime, default=datetime.utcnow)


class ReportSnapshot(Base):
    """Зафиксированная версия отчёта.

    payload — словарь проекта на момент фиксации, settings — настройки отчёта.
    DOCX и копии изображений лежат в uploads/snapshots/<project_id>/v<version>/,
    поэтому последующие правки проекта не меняют уже выпущенную версию.
    """
    __tablename__ = "report_snapshots"
    __table_args__ = (UniqueConstraint("project_id", "version", name="uq_report_snapshot_version"),)

    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"),
                        nullable=False, index=True)
    version = Column(Integer, nullable=False)
    status = Column(String(16), nullable=False, default="draft", index=True)
    comment = Column(Text, default="")
    review_comment = Column(Text, default="")
    comments = Column(JSON, default=list)
    payload = Column(JSON, nullable=False)
    settings = Column(JSON, nullable=False)
    checks = Column(JSON, default=dict)
    files = Column(JSON, default=dict)
    docx_path = Column(String(512), default="")
    docx_sha256 = Column(String(64), default="")
    docx_size = Column(Integer, default=0)
    pdf_path = Column(String(512), default="")
    pdf_sha256 = Column(String(64), default="")
    pdf_size = Column(Integer, default=0)
    created_by = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    approved_by = Column(Integer, ForeignKey("users.id"))
    approved_at = Column(DateTime)
    sent_at = Column(DateTime)

    project = relationship("Project", back_populates="snapshots")
    creator = relationship("User", foreign_keys=[created_by])
    approver = relationship("User", foreign_keys=[approved_by])


class FindingTemplate(Base):
    """Типовая находка: общие формулировки, оценка и ссылки на методики.

    В проект копируются значения, поэтому изменение шаблона не переписывает
    уже выпущенные отчёты.
    """
    __tablename__ = "finding_templates"

    id = Column(Integer, primary_key=True)
    title = Column(String(1024), nullable=False, index=True)
    category = Column(String(256), default="")
    description = Column(Text, default="")
    recommendations = Column(Text, default="")
    cvss_vector = Column(String(256), default="")
    fstec_k = Column(String(32), default="")
    fstec_l = Column(String(32), default="")
    fstec_p = Column(String(32), default="")
    fstec_e = Column(String(32), default="")
    fstec_h = Column(String(32), default="")
    owasp = Column(String(16), default="")
    wstg = Column(String(16), default="")
    threat_codes = Column(JSON, default=list)
    tags = Column(JSON, default=list)
    language = Column(String(8), default="ru")
    created_by = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    creator = relationship("User", foreign_keys=[created_by])


class AuditEntry(Base):
    """Журнал изменений проекта: кто, когда и что добавил, изменил или удалил."""
    __tablename__ = "audit_log"
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"))
    user_name = Column(String(256), default="")            # снимок имени: запись остаётся после удаления пользователя
    at = Column(DateTime, default=datetime.utcnow, index=True)
    entity = Column(String(32), nullable=False)            # project | vuln | image
    entity_id = Column(Integer)
    entity_title = Column(String(1024), default="")
    action = Column(String(16), nullable=False)            # create | update | delete
    fields = Column(JSON, default=list)
