from marshmallow import Schema, fields, validate

ALLOWED_ROLES = ("user", "auditor", "admin")

class RegisterSchema(Schema):
    name = fields.Str(
        required=True,
        validate=validate.And(validate.Length(min=1, max=100), validate.Regexp(r".*\S.*")),
    )
    username = fields.Str(
        required=True,
        validate=validate.And(
            validate.Length(min=3, max=80),
            validate.Regexp(r"^[a-zA-Z0-9_.-]+$"),
        ),
    )
    password = fields.Str(
        required=True,
        load_only=True,
        validate=validate.Length(min=6, max=128),
    )

class LoginSchema(Schema):
    username = fields.Str(required=True, validate=validate.Length(min=1, max=80))
    password = fields.Str(required=True, load_only=True, validate=validate.Length(min=1, max=128))

class RoleUpdateSchema(Schema):
    role = fields.Str(required=True, validate=validate.OneOf(ALLOWED_ROLES))

class CategoryCreateSchema(Schema):
    name = fields.Str(
        required=True,
        validate=validate.And(validate.Length(min=1, max=100), validate.Regexp(r".*\S.*")),
    )
    user_id = fields.Int(required=False, allow_none=True, load_default=None)

class CategoryQuerySchema(Schema):
    user_id = fields.Int(required=False, allow_none=True, load_default=None)

class RecordCreateSchema(Schema):
    user_id = fields.Int(required=False, validate=validate.Range(min=1))
    category_id = fields.Int(required=True, validate=validate.Range(min=1))
    amount = fields.Decimal(
        required=True,
        as_string=False,
        places=2,
        validate=validate.Range(min=0.01),
    )

class RecordFilterQuerySchema(Schema):
    user_id = fields.Int(required=False, validate=validate.Range(min=1))
    category_id = fields.Int(required=False, validate=validate.Range(min=1))

class UserDTOSchema(Schema):
    id = fields.Int(dump_only=True)
    name = fields.Str(dump_only=True)
    username = fields.Str(dump_only=True)
    role = fields.Str(dump_only=True)

class CategoryDTOSchema(Schema):
    id = fields.Int(dump_only=True)
    name = fields.Str(dump_only=True)
    user_id = fields.Int(dump_only=True, allow_none=True)
    is_global = fields.Method("get_is_global", dump_only=True)

    def get_is_global(self, obj):
        return obj.user_id is None

class RecordDTOSchema(Schema):
    id = fields.Int(dump_only=True)
    user_id = fields.Int(dump_only=True)
    category_id = fields.Int(dump_only=True)
    created_at = fields.DateTime(format="iso", dump_only=True)
    amount = fields.Float(dump_only=True)