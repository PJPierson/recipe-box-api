import os
import sqlite3
from datetime import UTC, datetime, timedelta
from functools import wraps

import jwt
from dotenv import load_dotenv
from flask import Flask, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()

DATABASE = "recipes.db"

app = Flask(__name__)
app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET")

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def recipe_to_dict(row):
    return {
        "id": row["id"],
        "title": row["title"],
        "ingredients": row["ingredients"],
        "instructions": row["instructions"],
        "is_public": bool(row["is_public"]),
        "owner_id": row["owner_id"],
    }

def get_authenticated_user():
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return None, None, (jsonify({"error": "Missing or invalid Authorization header"}), 401)

    token = auth_header.removeprefix("Bearer ").strip()
    try:
        payload = jwt.decode(
            token,
            app.config["JWT_SECRET_KEY"],
            algorithms=["HS256"],
        )
    except jwt.ExpiredSignatureError:
        return None, None, (jsonify({"error": "Token has expired, please log in again"}), 401)
    except jwt.InvalidTokenError:
        return None, None, (jsonify({"error": "Invalid token"}), 401)

    sub = payload.get("sub")
    role = payload.get("role")

    if not sub:
        return None, None, (jsonify({"error": "Invalid token"}), 401)

    try:
        user_id = int(sub)
    except (TypeError, ValueError):
        return None, None, (jsonify({"error": "Invalid token"}), 401)

    # If somehow role missing, treat as ordinary user
    if role is None:
        role = "user"

    return user_id, role, None

def owner_or_admin_required(get_resource_owner):
    def decorator(route_func):
        @wraps(route_func)
        def wrapper(*args, **kwargs):
            user_id, role, auth_error = get_authenticated_user()
            if auth_error:
                return auth_error

            resource_id = kwargs.get("recipe_id")
            db = get_db()

            owner_id = get_resource_owner(resource_id, db)
            if owner_id is None:
                return jsonify({"error": "recipe not found"}), 404

            if owner_id != user_id and role != "admin":
                return jsonify({"error": "Forbidden"}), 403

            return route_func(*args, **kwargs)
        return wrapper
    return decorator

def get_recipe_owner(recipe_id, db):
    row = db.execute(
        "SELECT owner_id FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    return row["owner_id"] if row else None

@app.get("/")
def hello():
    return jsonify({"message": "Recipe Box API", "recipes": "/recipes"})

@app.post("/login")
def login_user():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "a JSON body is required"}), 400

    username = data.get("username")
    password = data.get("password")

    if (
        not isinstance(username, str) or not username.strip()
        or not isinstance(password, str) or not password
    ):
        return jsonify({"error": "username and password are required"}), 400

    username = username.strip()
    row = get_db().execute(
        "SELECT id, username, password_hash, role FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    if row is None or not check_password_hash(row["password_hash"], password):
        return jsonify({"error": "Invalid credentials"}), 401

    user_id = row["id"]
    username = row["username"]
    role = row["role"]

    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "exp": datetime.now(UTC) + timedelta(hours=1),
    }

    token = jwt.encode(
        payload,
        app.config["JWT_SECRET_KEY"],
        algorithm="HS256",
    )

    return jsonify({
        "token": token,
        "user": {
            "id": user_id,
            "username": username,
            "role": role,
        },
    }), 200


@app.get("/recipes")
def list_recipes():
    rows = get_db().execute("SELECT * FROM recipes ORDER BY id").fetchall()
    return jsonify([recipe_to_dict(r) for r in rows])


@app.get("/recipes/<int:recipe_id>")
def get_recipe(recipe_id):
    row = get_db().execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404

    if not row["is_public"]:
        user_id, role, auth_error = get_authenticated_user()
        if auth_error:
            return auth_error
        if user_id != row["owner_id"] and role != "admin":
            return jsonify({"error": "Forbidden"}), 403

    return jsonify(recipe_to_dict(row)), 200


@app.post("/recipes")
def create_recipe():
    user_id, role, auth_error = get_authenticated_user()
    if auth_error:
        return auth_error

    data = request.get_json(silent=True)
    if not data or not data.get("title") or not data.get("ingredients"):
        return jsonify({"error": "title and ingredients are required"}), 400

    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO recipes (title, ingredients, instructions, is_public, owner_id)"
            " VALUES (?, ?, ?, ?, ?)",
            (
                data["title"],
                data["ingredients"],
                data.get("instructions", ""),
                1 if data.get("is_public", True) else 0,
                user_id,
            ),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409

    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (cur.lastrowid,)
    ).fetchone()
    return jsonify(recipe_to_dict(row)), 201

@app.patch("/recipes/<int:recipe_id>")
@owner_or_admin_required(get_recipe_owner)
def update_recipe(recipe_id):
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "a JSON body is required"}), 400

    fields, values = [], []
    for column in ("title", "ingredients", "instructions"):
        if column in data:
            fields.append(f"{column} = ?")
            values.append(data[column])
    if "is_public" in data:
        fields.append("is_public = ?")
        values.append(1 if data["is_public"] else 0)
    if not fields:
        return jsonify({"error": "nothing to update"}), 400

    values.append(recipe_id)
    db = get_db()
    try:
        db.execute(
            f"UPDATE recipes SET {', '.join(fields)} WHERE id = ?", values
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409

    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    return jsonify(recipe_to_dict(row)), 200


@app.delete("/recipes/<int:recipe_id>")
@owner_or_admin_required(get_recipe_owner)
def delete_recipe(recipe_id):
    db = get_db()
    db.execute("DELETE FROM recipes WHERE id = ?", (recipe_id,))
    db.commit()
    return "", 204


def user_to_dict(row):
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
    }

@app.post("/register")
@app.post("/users")
def register_user():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "a JSON body is required"}), 400

    username = data.get("username")
    email = data.get("email")
    password = data.get("password")

    if (
        not isinstance(username, str) or not username.strip()
        or not isinstance(email, str) or not email.strip()
        or not isinstance(password, str) or not password
    ):
        return jsonify({"error": "username, email, and password are required"}), 400

    username = username.strip()
    email = email.strip()
    password_hash = generate_password_hash(password)

    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (username, email, password_hash),
        )
        db.commit()
    except sqlite3.IntegrityError as exc:
        err_msg = str(exc).lower()
        if "username" in err_msg:
            return jsonify({"error": "username already exists"}), 409
        if "email" in err_msg:
            return jsonify({"error": "email already exists"}), 409
        return jsonify({"error": "username or email already exists"}), 409

    row = db.execute(
        "SELECT id, username, email FROM users WHERE id = ?", (cur.lastrowid,)
    ).fetchone()
    return jsonify(user_to_dict(row)), 201


if __name__ == "__main__":
    app.run(debug=True)
