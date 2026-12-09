import os
import tempfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

os.environ["DATABASE_URL"] = "sqlite://"
os.environ["JWT_SECRET"] = "test-secret"
os.environ["UPLOAD_DIR"] = tempfile.mkdtemp(prefix="reports-test-uploads-")

from app import models, security  # noqa: E402
from app.db import Base, get_db  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture()
def env():
    """Изолированная SQLite-база и подмена текущего пользователя.

    TestClient не открывается как контекстный менеджер: обработчики startup
    (создание каталогов, проверка PostgreSQL) тестам не нужны.
    """
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    session = Session()
    state = {"user_id": None}

    def override_db():
        yield session

    def fake_user():
        return session.get(models.User, state["user_id"])

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[security.current_user] = fake_user
    client = TestClient(app)

    def add_user(login, role="executor"):
        u = models.User(login=login, full_name=login, role=role, is_active=True,
                        password_hash=security.hash_password("secret"))
        session.add(u)
        session.commit()
        return u

    def act_as(user):
        state["user_id"] = user.id

    users = {
        "admin": add_user("admin", "admin"),
        "creator": add_user("creator"),
        "member": add_user("member"),
        "reviewer": add_user("reviewer"),
        "outsider": add_user("outsider"),
    }
    act_as(users["creator"])
    yield {"client": client, "session": session, "users": users, "act_as": act_as}

    app.dependency_overrides.clear()
    session.close()
    engine.dispose()
