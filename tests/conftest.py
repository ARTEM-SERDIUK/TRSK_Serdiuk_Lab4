import os

import pytest
from flask_jwt_extended import create_access_token

from app import create_app
from auth import hash_password
from models import UserModel, db

@pytest.fixture(scope="session")
def app():
    database_url = os.getenv(
        "DATABASE_URL",
        "postgresql+psycopg2://expense_user:expense_pass@localhost:5432/expense_db",
    )
    application = create_app(
        {
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": database_url,
            "JWT_SECRET_KEY": os.getenv("JWT_SECRET_KEY", "test-ci-secret-key"),
        }
    )
    with application.app_context():
        db.drop_all()
        db.create_all()
    yield application
    with application.app_context():
        db.session.remove()
        db.drop_all()

@pytest.fixture(autouse=True)
def clean_tables(app):
    with app.app_context():
        for table in reversed(db.metadata.sorted_tables):
            db.session.execute(table.delete())
        db.session.commit()

@pytest.fixture()
def client(app):
    return app.test_client()

def _create_user_with_token(app, username: str, role: str) -> tuple[int, dict[str, str]]:
    with app.app_context():
        user = UserModel(
            name=f"Test {role.capitalize()}",
            username=username,
            password_hash=hash_password("Secret123!"),
            role=role,
        )
        db.session.add(user)
        db.session.commit()
        token = create_access_token(
            identity=str(user.id),
            additional_claims={"roles": [user.role]},
        )
        return user.id, {"Authorization": f"Bearer {token}"}

@pytest.fixture()
def user_account(app):
    return _create_user_with_token(app, "regular_user", "user")

@pytest.fixture()
def second_user_account(app):
    return _create_user_with_token(app, "second_user", "user")

@pytest.fixture()
def auditor_account(app):
    return _create_user_with_token(app, "auditor_user", "auditor")

@pytest.fixture()
def admin_account(app):
    return _create_user_with_token(app, "admin_user", "admin")