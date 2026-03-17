from flask import Flask, request, jsonify
from functools import wraps
import jwt
import datetime
import hashlib

app = Flask(__name__)
app.config["SECRET_KEY"] = "supersecretkey123"

# -------------------------
# Fake user database
# -------------------------
USERS = {
    1: {"id": 1, "username": "admin",  "password": "admin123",  "role": "admin",  "email": "admin@matrix.com",  "ssn": "123-45-6789", "balance": 99999},
    2: {"id": 2, "username": "alice",  "password": "alice123",  "role": "user",   "email": "alice@matrix.com",  "ssn": "987-65-4321", "balance": 1500},
    3: {"id": 3, "username": "bob",    "password": "bob123",    "role": "user",   "email": "bob@matrix.com",    "ssn": "456-78-9012", "balance": 2500},
}

# -------------------------
# Vuln 1 — Weak JWT secret
# Token never expires properly
# -------------------------
def generate_token(user_id, role):
    payload = {
        "user_id": user_id,
        "role": role,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=24)
    }
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")


def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if not token:
            return jsonify({"error": "Token missing"}), 401
        try:
            data = jwt.decode(token, app.config["SECRET_KEY"], algorithms=["HS256"])
            request.user_id = data["user_id"]
            request.role = data["role"]
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401
        except Exception:
            return jsonify({"error": "Invalid token"}), 401
        return f(*args, **kwargs)
    return decorated


# -------------------------
# Route 1 — Login
# Vuln: returns JWT with role in token
# Vuln: password stored/compared as MD5
# -------------------------
@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")

    # Weak crypto — MD5 hashing
    md5_pass = hashlib.md5(password.encode()).hexdigest()
    print(f"[LOG] Login attempt: username={username} password={password} md5={md5_pass}")

    for uid, user in USERS.items():
        if user["username"] == username and user["password"] == password:
            token = generate_token(uid, user["role"])
            return jsonify({
                "token": token,
                "user_id": uid,
                "role": user["role"]
            })

    return jsonify({"error": "Invalid credentials"}), 401


# -------------------------
# Route 2 — Get user profile
# VULN: IDOR — no ownership check
# Any logged in user can get any user's data
# -------------------------
@app.route("/api/user/<int:user_id>", methods=["GET"])
@token_required
def get_user(user_id):
    user = USERS.get(user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    # Returns sensitive data including SSN and balance
    return jsonify({
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "ssn": user["ssn"],
        "balance": user["balance"],
        "role": user["role"]
    })


# -------------------------
# Route 3 — Get all users
# VULN: No admin check — any user can list all users
# -------------------------
@app.route("/api/users", methods=["GET"])
@token_required
def get_all_users():
    return jsonify(list(USERS.values()))


# -------------------------
# Route 4 — Update profile
# VULN: Mass assignment — user can update role
# -------------------------
@app.route("/api/user/<int:user_id>/update", methods=["POST"])
@token_required
def update_user(user_id):
    data = request.get_json()
    if user_id not in USERS:
        return jsonify({"error": "User not found"}), 404

    # Mass assignment vuln — accepts any field including role
    for key, value in data.items():
        USERS[user_id][key] = value

    return jsonify({"message": "Updated", "user": USERS[user_id]})


# -------------------------
# Route 5 — Delete user
# VULN: No auth check at all
# -------------------------
@app.route("/api/user/<int:user_id>/delete", methods=["DELETE"])
def delete_user(user_id):
    if user_id in USERS:
        del USERS[user_id]
        return jsonify({"message": "Deleted"})
    return jsonify({"error": "Not found"}), 404


# -------------------------
# Route 6 — Secret admin panel
# VULN: Role checked client side only
# -------------------------
@app.route("/api/admin/panel", methods=["GET"])
@token_required
def admin_panel():
    # Checks role from token — but token role can be forged
    if request.role != "admin":
        return jsonify({"error": "Admins only"}), 403
    return jsonify({
        "message": "Welcome to admin panel",
        "all_users": list(USERS.values()),
        "server_key": app.config["SECRET_KEY"]
    })


# -------------------------
# Route 7 — No rate limiting on login
# VULN: Brute force possible
# -------------------------
@app.route("/api/ping", methods=["GET"])
def ping():
    return jsonify({"status": "ok", "version": "1.0"})


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)