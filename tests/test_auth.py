import pytest

from auth import verify_password
from models import UserModel

def test_liveness_timestamp(client):
    response = client.get("/healthz/live")
    assert response.status_code == 200
    assert response.json["status"] == "alive"

@pytest.mark.freeze_time("2026-10-05 12:00:00")
def test_frozen_time_check(client):
    response = client.get("/healthz/live")
    assert response.status_code == 200
    assert response.json["timestamp"].startswith("2026-10-05T12:00:00")

def test_register_and_argon2_password_hashing(app, client):
    response = client.post(
        "/register",
        json={
            "name": "Artem Serdiuk",
            "username": "artem_io41",
            "password": "Password",
        },
    )
    assert response.status_code == 201
    assert response.json["role"] == "user"
    assert "password_hash" not in response.json

    with app.app_context():
        saved = UserModel.query.filter_by(username="artem_io41").first()
        assert saved is not None
        assert saved.password_hash != "Password"
        assert saved.password_hash.startswith("$argon2")
        assert verify_password("Password", saved.password_hash)

def test_login_success_and_invalid_credentials(client):
    client.post(
        "/register",
        json={
            "name": "Login Tester",
            "username": "login_user",
            "password": "ValidPassword1",
        },
    )

    bad_resp = client.post(
        "/login",
        json={"username": "login_user", "password": "WrongPassword"},
    )
    assert bad_resp.status_code == 401

    ok_resp = client.post(
        "/login",
        json={"username": "login_user", "password": "ValidPassword1"},
    )
    assert ok_resp.status_code == 200
    assert "access_token" in ok_resp.json
    assert ok_resp.json["user"]["role"] == "user"

def test_unauthorized_access_without_token(client):
    response = client.get("/users")
    assert response.status_code == 401
    assert response.json["error"] == "unauthorized"

def test_rbac_user_forbidden_on_admin_routes(client, user_account):
    _, user_headers = user_account

    resp_users = client.get("/users", headers=user_headers)
    assert resp_users.status_code == 403
    assert resp_users.json["error"] == "forbidden"

    resp_global = client.post(
        "/category/global",
        headers=user_headers,
        json={"name": "Global Food"},
    )
    assert resp_global.status_code == 403
    assert resp_global.json["error"] == "forbidden"

def test_user_cannot_access_foreign_profile_returns_404(client, user_account, second_user_account):
    _, user1_headers = user_account
    user2_id, _ = second_user_account

    resp = client.get(f"/user/{user2_id}", headers=user1_headers)
    assert resp.status_code == 404

def test_auditor_read_only_access(client, auditor_account, admin_account):
    _, auditor_headers = auditor_account
    _, admin_headers = admin_account

    assert client.get("/users", headers=auditor_headers).status_code == 200

    cat_resp = client.post(
        "/category/global",
        headers=admin_headers,
        json={"name": "Transport"},
    )
    cat_id = cat_resp.json["id"]

    write_cat = client.post(
        "/category",
        headers=auditor_headers,
        json={"name": "Blocked"},
    )
    assert write_cat.status_code == 403

    write_rec = client.post(
        "/record",
        headers=auditor_headers,
        json={"category_id": cat_id, "amount": 50.0},
    )
    assert write_rec.status_code == 403

def test_end_to_end_records_and_variant2_categories(
    client,
    user_account,
    second_user_account,
    admin_account,
):
    user1_id, user1_headers = user_account
    _, user2_headers = second_user_account
    _, admin_headers = admin_account

    global_cat = client.post(
        "/category/global",
        headers=admin_headers,
        json={"name": "Utilities"},
    ).json

    personal_cat = client.post(
        "/category",
        headers=user1_headers,
        json={"name": "Coffee"},
    ).json
    assert personal_cat["user_id"] == user1_id

    user2_categories = client.get("/category", headers=user2_headers).json
    visible_ids = [c["id"] for c in user2_categories]
    assert global_cat["id"] in visible_ids
    assert personal_cat["id"] not in visible_ids

    rec_resp = client.post(
        "/record",
        headers=user1_headers,
        json={"category_id": personal_cat["id"], "amount": 125.5},
    )
    assert rec_resp.status_code == 201
    record_id = rec_resp.json["id"]

    assert client.get(f"/record/{record_id}", headers=user2_headers).status_code == 404
    assert client.delete(f"/record/{record_id}", headers=user2_headers).status_code == 404
    assert client.delete(f"/record/{record_id}", headers=user1_headers).status_code == 204