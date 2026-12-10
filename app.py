import os
from datetime import UTC, datetime

from flask import Flask, jsonify, request
from flask_jwt_extended import (
    create_access_token,
    get_jwt,
    get_jwt_identity,
    jwt_required,
)
from flask_migrate import Migrate
from marshmallow import ValidationError
from sqlalchemy import or_, text

from auth import (
    hash_password,
    jwt,
    register_jwt_callbacks,
    roles_required,
    verify_password,
)
from models import CategoryModel, RecordModel, UserModel, db
from schemas import (
    CategoryCreateSchema,
    CategoryDTOSchema,
    CategoryQuerySchema,
    LoginSchema,
    RecordCreateSchema,
    RecordDTOSchema,
    RecordFilterQuerySchema,
    RegisterSchema,
    RoleUpdateSchema,
    UserDTOSchema,
)

register_schema = RegisterSchema()
login_schema = LoginSchema()
role_update_schema = RoleUpdateSchema()
user_dto_schema = UserDTOSchema()
users_dto_schema = UserDTOSchema(many=True)

category_create_schema = CategoryCreateSchema()
category_query_schema = CategoryQuerySchema()
category_dto_schema = CategoryDTOSchema()
categories_dto_schema = CategoryDTOSchema(many=True)

record_create_schema = RecordCreateSchema()
record_filter_schema = RecordFilterQuerySchema()
record_dto_schema = RecordDTOSchema()
records_dto_schema = RecordDTOSchema(many=True)

def _current_user_id() -> int:
    return int(get_jwt_identity())

def _current_roles() -> list[str]:
    return get_jwt().get("roles", [])

def create_app(test_config: dict | None = None) -> Flask:
    application = Flask(__name__)
    application.config["SQLALCHEMY_DATABASE_URI"] = os.getenv(
        "DATABASE_URL",
        "postgresql+psycopg2://expense_user:expense_pass@localhost:5432/expense_db",
    )
    application.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    application.config["JWT_SECRET_KEY"] = os.getenv(
        "JWT_SECRET_KEY",
        "dev-super-secret-jwt-key-change-me",
    )
    if test_config:
        application.config.update(test_config)

    db.init_app(application)
    Migrate(application, db)
    jwt.init_app(application)
    register_jwt_callbacks(jwt)

    register_routes(application)
    return application

def register_routes(application: Flask) -> None:
    @application.route("/healthz/live", methods=["GET"])
    def liveness_check():
        return jsonify(
            {
                "status": "alive",
                "timestamp": datetime.now(UTC).isoformat(),
            }
        ), 200

    @application.route("/healthz/ready", methods=["GET"])
    def readiness_check():
        try:
            db.session.execute(text("SELECT 1"))
            return jsonify(
                {
                    "status": "ready",
                    "database": "postgresql",
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            ), 200
        except Exception as exc:
            return jsonify(
                {
                    "status": "unavailable",
                    "database": "postgresql",
                    "error": str(exc),
                }
            ), 503

    @application.route("/register", methods=["POST"])
    def register():
        payload = request.get_json(silent=True) or {}
        try:
            data = register_schema.load(payload)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        username = data["username"].strip()
        if UserModel.query.filter_by(username=username).first():
            return jsonify(
                {"error": "conflict", "message": "Username already exists"}
            ), 409

        user = UserModel(
            name=data["name"].strip(),
            username=username,
            password_hash=hash_password(data["password"]),
            role="user",
        )
        db.session.add(user)
        db.session.commit()
        return jsonify(user_dto_schema.dump(user)), 201

    @application.route("/login", methods=["POST"])
    def login():
        payload = request.get_json(silent=True) or {}
        try:
            data = login_schema.load(payload)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        user = UserModel.query.filter_by(username=data["username"].strip()).first()
        if not user or not verify_password(data["password"], user.password_hash):
            return jsonify(
                {"error": "unauthorized", "message": "Invalid username or password"}
            ), 401

        access_token = create_access_token(
            identity=str(user.id),
            additional_claims={"roles": [user.role]},
        )
        return jsonify(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "user": user_dto_schema.dump(user),
            }
        ), 200

    @application.route("/users", methods=["GET"])
    @roles_required("auditor", "admin")
    def get_users():
        users = UserModel.query.order_by(UserModel.id).all()
        return jsonify(users_dto_schema.dump(users)), 200

    @application.route("/user/<int:user_id>", methods=["GET"])
    @jwt_required()
    def get_user(user_id: int):
        roles = _current_roles()
        if "admin" not in roles and "auditor" not in roles and user_id != _current_user_id():
            return jsonify({"error": "not_found", "message": f"User {user_id} not found"}), 404

        user = db.session.get(UserModel, user_id)
        if not user:
            return jsonify({"error": "not_found", "message": f"User {user_id} not found"}), 404
        return jsonify(user_dto_schema.dump(user)), 200

    @application.route("/user/<int:user_id>", methods=["DELETE"])
    @roles_required("admin")
    def delete_user(user_id: int):
        user = db.session.get(UserModel, user_id)
        if not user:
            return jsonify({"error": "not_found", "message": f"User {user_id} not found"}), 404
        db.session.delete(user)
        db.session.commit()
        return "", 204

    @application.route("/user/<int:user_id>/role", methods=["PATCH"])
    @roles_required("admin")
    def update_user_role(user_id: int):
        payload = request.get_json(silent=True) or {}
        try:
            data = role_update_schema.load(payload)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        user = db.session.get(UserModel, user_id)
        if not user:
            return jsonify({"error": "not_found", "message": f"User {user_id} not found"}), 404

        user.role = data["role"]
        db.session.commit()
        return jsonify(user_dto_schema.dump(user)), 200

    @application.route("/category", methods=["GET"])
    @jwt_required()
    def get_categories():
        try:
            query_params = category_query_schema.load(request.args)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        roles = _current_roles()
        current_id = _current_user_id()
        requested_user_id = query_params.get("user_id")

        if "admin" in roles or "auditor" in roles:
            if requested_user_id is None:
                categories = (
                    CategoryModel.query.filter(CategoryModel.user_id.is_(None))
                    .order_by(CategoryModel.id)
                    .all()
                )
            else:
                if not db.session.get(UserModel, requested_user_id):
                    return jsonify(
                        {
                            "error": "not_found",
                            "message": f"User {requested_user_id} not found",
                        }
                    ), 404
                categories = (
                    CategoryModel.query.filter(
                        or_(
                            CategoryModel.user_id.is_(None),
                            CategoryModel.user_id == requested_user_id,
                        )
                    )
                    .order_by(CategoryModel.id)
                    .all()
                )
        else:
            if requested_user_id is not None and requested_user_id != current_id:
                return jsonify(
                    {
                        "error": "not_found",
                        "message": f"User {requested_user_id} not found",
                    }
                ), 404
            categories = (
                CategoryModel.query.filter(
                    or_(
                        CategoryModel.user_id.is_(None),
                        CategoryModel.user_id == current_id,
                    )
                )
                .order_by(CategoryModel.id)
                .all()
            )

        return jsonify(categories_dto_schema.dump(categories)), 200

    @application.route("/category", methods=["POST"])
    @roles_required("user", "admin")
    def create_personal_category():
        payload = request.get_json(silent=True) or {}
        try:
            data = category_create_schema.load(payload)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        roles = _current_roles()
        current_id = _current_user_id()
        target_user_id = data.get("user_id")

        if "admin" in roles:
            if target_user_id is not None and not db.session.get(UserModel, target_user_id):
                return jsonify(
                    {
                        "error": "not_found",
                        "message": f"User {target_user_id} does not exist",
                    }
                ), 404
        else:
            if target_user_id is not None and target_user_id != current_id:
                return jsonify(
                    {
                        "error": "forbidden",
                        "message": "Access denied: insufficient privileges",
                    }
                ), 403
            target_user_id = current_id

        category = CategoryModel(name=data["name"].strip(), user_id=target_user_id)
        db.session.add(category)
        db.session.commit()
        return jsonify(category_dto_schema.dump(category)), 201

    @application.route("/category/global", methods=["POST"])
    @roles_required("admin")
    def create_global_category():
        payload = request.get_json(silent=True) or {}
        try:
            data = category_create_schema.load(payload)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        category = CategoryModel(name=data["name"].strip(), user_id=None)
        db.session.add(category)
        db.session.commit()
        return jsonify(category_dto_schema.dump(category)), 201

    @application.route("/category/<int:category_id>", methods=["DELETE"])
    @roles_required("user", "admin")
    def delete_category(category_id: int):
        category = db.session.get(CategoryModel, category_id)
        if not category:
            return jsonify(
                {"error": "not_found", "message": f"Category {category_id} not found"}
            ), 404

        roles = _current_roles()
        if "admin" not in roles:
            if category.user_id is None:
                return jsonify(
                    {
                        "error": "forbidden",
                        "message": "Access denied: insufficient privileges",
                    }
                ), 403
            if category.user_id != _current_user_id():
                return jsonify(
                    {
                        "error": "not_found",
                        "message": f"Category {category_id} not found",
                    }
                ), 404

        db.session.delete(category)
        db.session.commit()
        return "", 204

    @application.route("/record", methods=["POST"])
    @roles_required("user", "admin")
    def create_record():
        payload = request.get_json(silent=True) or {}
        try:
            data = record_create_schema.load(payload)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        roles = _current_roles()
        current_id = _current_user_id()
        target_user_id = data.get("user_id", current_id)

        if "admin" not in roles and target_user_id != current_id:
            return jsonify(
                {
                    "error": "forbidden",
                    "message": "Access denied: insufficient privileges",
                }
            ), 403

        user = db.session.get(UserModel, target_user_id)
        if not user:
            return jsonify(
                {"error": "not_found", "message": f"User {target_user_id} does not exist"}
            ), 404

        category = db.session.get(CategoryModel, data["category_id"])
        if not category:
            return jsonify(
                {
                    "error": "not_found",
                    "message": f"Category {data['category_id']} does not exist",
                }
            ), 404

        if category.user_id is not None and category.user_id != user.id:
            return jsonify(
                {
                    "error": "forbidden_category",
                    "message": "Personal category belongs to another user",
                }
            ), 403

        record = RecordModel(
            user_id=user.id,
            category_id=category.id,
            amount=data["amount"],
        )
        db.session.add(record)
        db.session.commit()
        return jsonify(record_dto_schema.dump(record)), 201

    @application.route("/record/<int:record_id>", methods=["GET"])
    @jwt_required()
    def get_record(record_id: int):
        record = db.session.get(RecordModel, record_id)
        if not record:
            return jsonify(
                {"error": "not_found", "message": f"Record {record_id} not found"}
            ), 404

        roles = _current_roles()
        if "admin" not in roles and "auditor" not in roles and record.user_id != _current_user_id():
            return jsonify(
                {"error": "not_found", "message": f"Record {record_id} not found"}
            ), 404

        return jsonify(record_dto_schema.dump(record)), 200

    @application.route("/record/<int:record_id>", methods=["DELETE"])
    @roles_required("user", "admin")
    def delete_record(record_id: int):
        record = db.session.get(RecordModel, record_id)
        if not record:
            return jsonify(
                {"error": "not_found", "message": f"Record {record_id} not found"}
            ), 404

        roles = _current_roles()
        if "admin" not in roles and record.user_id != _current_user_id():
            return jsonify(
                {"error": "not_found", "message": f"Record {record_id} not found"}
            ), 404

        db.session.delete(record)
        db.session.commit()
        return "", 204

    @application.route("/record", methods=["GET"])
    @jwt_required()
    def filter_records():
        if "user_id" not in request.args and "category_id" not in request.args:
            return jsonify(
                {
                    "error": "invalid_request",
                    "message": (
                        "At least one query parameter ('user_id' or 'category_id') "
                        "is required for filtration"
                    ),
                }
            ), 400

        try:
            query_params = record_filter_schema.load(request.args)
        except ValidationError as err:
            return jsonify({"error": "invalid_request", "errors": err.messages}), 400

        roles = _current_roles()
        current_id = _current_user_id()
        query = RecordModel.query

        if "admin" in roles or "auditor" in roles:
            if "user_id" in query_params:
                query = query.filter_by(user_id=query_params["user_id"])
        else:
            if "user_id" in query_params and query_params["user_id"] != current_id:
                return jsonify(
                    {
                        "error": "forbidden",
                        "message": "Access denied: insufficient privileges",
                    }
                ), 403
            query = query.filter_by(user_id=current_id)

        if "category_id" in query_params:
            query = query.filter_by(category_id=query_params["category_id"])

        records = query.order_by(RecordModel.id).all()
        return jsonify(records_dto_schema.dump(records)), 200

app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)