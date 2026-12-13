import os
import json
import hmac
import sqlite3
import secrets
import urllib.request
import urllib.error

from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import (
    Flask, jsonify, request, send_from_directory,
    session
)

app = Flask(__name__)

app.secret_key = os.environ.get("FLASK_SECRET_KEY", "")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8)
)

DB_PATH = os.environ.get("DATABASE_PATH", "aimax.db")


# ---------- DATABASE ----------

def db():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT DEFAULT '',
                plan TEXT DEFAULT 'free',
                premium_until TEXT,
                created_at TEXT NOT NULL
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS plans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                days INTEGER NOT NULL,
                price INTEGER NOT NULL,
                active INTEGER DEFAULT 1
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS admin_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                action TEXT NOT NULL,
                details TEXT DEFAULT '',
                created_at TEXT NOT NULL
            )
        """)

        count = con.execute(
            "SELECT COUNT(*) FROM plans"
        ).fetchone()[0]

        if count == 0:
            for days in (7, 14, 21, 30):
                con.execute(
                    "INSERT INTO plans(name, days, price) VALUES(?,?,?)",
                    (f"{days}-day plan", days, 0)
                )


init_db()


# ---------- GENERAL ----------

def now():
    return datetime.now(timezone.utc).isoformat()


def log_action(action, details=""):
    with db() as con:
        con.execute(
            "INSERT INTO admin_logs(action, details, created_at) VALUES(?,?,?)",
            (action, details[:500], now())
        )


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            return jsonify({"error": "Admin login required."}), 401
        return fn(*args, **kwargs)
    return wrapper


def csrf_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        token = request.headers.get("X-CSRF-Token", "")
        saved = session.get("csrf_token", "")

        if not saved or not hmac.compare_digest(token, saved):
            return jsonify({"error": "Invalid security token."}), 403

        return fn(*args, **kwargs)
    return wrapper


@app.route("/")
def home():
    return send_from_directory(".", "index.html")


@app.route("/api/status")
def status():
    return jsonify({
        "name": "AIMAX AI",
        "status": "online",
        "ai_connected": bool(os.environ.get("ONE_XAI_API_KEY"))
    })


# ---------- AI CHAT ----------

@app.route("/api/chat", methods=["POST"])
def chat():
    api_key = os.environ.get("ONE_XAI_API_KEY")

    if not api_key:
        return jsonify({"error": "AI API key is not configured."}), 500

    data = request.get_json(silent=True) or {}
    message = data.get("message", "")

    if not isinstance(message, str):
        return jsonify({"error": "Invalid message."}), 400

    message = message.strip()

    if not message:
        return jsonify({"error": "Please enter a message."}), 400

    if len(message) > 12000:
        return jsonify({"error": "Message is too long."}), 400

    payload = {
        "model": os.environ.get("ONE_XAI_MODEL", "gpt-4o-mini"),
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are AIMAX AI, a helpful multilingual assistant. "
                    "Reply naturally in the user's language."
                )
            },
            {"role": "user", "content": message}
        ]
    }

    api_url = os.environ.get(
        "ONE_XAI_API_URL",
        "https://1xai.ir/v1/chat/completions"
    )

    req = urllib.request.Request(
        api_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": "Bearer " + api_key,
            "Content-Type": "application/json"
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(req, timeout=90) as response:
            result = json.loads(response.read().decode("utf-8"))

        answer = result["choices"][0]["message"]["content"]

        if not isinstance(answer, str) or not answer.strip():
            raise ValueError("Empty response")

        return jsonify({"reply": answer.strip()})

    except urllib.error.HTTPError as error:
        app.logger.error("AI HTTP error: %s", error.code)
        return jsonify({"error": "AI service error."}), 502

    except Exception:
        app.logger.exception("AI request failed")
        return jsonify({"error": "Could not connect to AI service."}), 502


# ---------- ADMIN LOGIN ----------

@app.route("/api/admin/login", methods=["POST"])
def admin_login():
    username = os.environ.get("ADMIN_USERNAME", "")
    password = os.environ.get("ADMIN_PASSWORD", "")

    if not username or not password or not app.secret_key:
        return jsonify({
            "error": "Admin security settings are not configured."
        }), 503

    data = request.get_json(silent=True) or {}
    entered_user = str(data.get("username", ""))
    entered_pass = str(data.get("password", ""))

    if (
        not hmac.compare_digest(entered_user, username)
        or not hmac.compare_digest(entered_pass, password)
    ):
        return jsonify({"error": "Incorrect login details."}), 401

    session.clear()
    session.permanent = True
    session["admin"] = True
    session["csrf_token"] = secrets.token_urlsafe(32)

    log_action("admin_login", "Administrator signed in")

    return jsonify({
        "success": True,
        "csrf_token": session["csrf_token"]
    })


@app.route("/api/admin/logout", methods=["POST"])
@admin_required
@csrf_required
def admin_logout():
    log_action("admin_logout", "Administrator signed out")
    session.clear()
    return jsonify({"success": True})


@app.route("/api/admin/me")
@admin_required
def admin_me():
    return jsonify({"authenticated": True})


# ---------- ADMIN DASHBOARD ----------

@app.route("/api/admin/dashboard")
@admin_required
def admin_dashboard():
    with db() as con:
        users = con.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        premium = con.execute("""
            SELECT COUNT(*) FROM users
            WHERE plan != 'free'
            AND premium_until > ?
        """, (now(),)).fetchone()[0]

        plans = con.execute(
            "SELECT * FROM plans ORDER BY days"
        ).fetchall()

    return jsonify({
        "users": users,
        "premium_users": premium,
        "plans": [dict(row) for row in plans]
    })


# ---------- USER MANAGEMENT ----------

@app.route("/api/admin/users")
@admin_required
def admin_users():
    query = request.args.get("q", "").strip()

    with db() as con:
        if query:
            rows = con.execute("""
                SELECT * FROM users
                WHERE username LIKE ? OR email LIKE ?
                ORDER BY id DESC LIMIT 100
            """, (f"%{query}%", f"%{query}%")).fetchall()
        else:
            rows = con.execute("""
                SELECT * FROM users
                ORDER BY id DESC LIMIT 100
            """).fetchall()

    return jsonify({"users": [dict(row) for row in rows]})


@app.route("/api/admin/users", methods=["POST"])
@admin_required
@csrf_required
def create_user():
    data = request.get_json(silent=True) or {}

    username = str(data.get("username", "")).strip()
    email = str(data.get("email", "")).strip()

    if not username or len(username) > 80:
        return jsonify({"error": "Invalid username."}), 400

    try:
        with db() as con:
            cur = con.execute("""
                INSERT INTO users(username, email, created_at)
                VALUES(?,?,?)
            """, (username, email[:150], now()))

        log_action("user_created", username)

        return jsonify({"success": True, "user_id": cur.lastrowid})

    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists."}), 409


@app.route("/api/admin/users/<int:user_id>/subscription", methods=["POST"])
@admin_required
@csrf_required
def change_subscription(user_id):
    data = request.get_json(silent=True) or {}
    plan = str(data.get("plan", "free"))

    if plan == "free":
        with db() as con:
            result = con.execute("""
                UPDATE users
                SET plan='free', premium_until=NULL
                WHERE id=?
            """, (user_id,))

        if result.rowcount == 0:
            return jsonify({"error": "User not found."}), 404

        log_action("subscription_removed", f"User {user_id}")
        return jsonify({"success": True})

    with db() as con:
        selected = con.execute("""
            SELECT * FROM plans
            WHERE name=? AND active=1
        """, (plan,)).fetchone()

        if not selected:
            return jsonify({"error": "Plan not found."}), 404

        user = con.execute(
            "SELECT * FROM users WHERE id=?", (user_id,)
        ).fetchone()

        if not user:
            return jsonify({"error": "User not found."}), 404

        current = user["premium_until"]

        try:
            expiry = datetime.fromisoformat(current) if current else None
        except ValueError:
            expiry = None

        start = (
            expiry if expiry and expiry > datetime.now(timezone.utc)
            else datetime.now(timezone.utc)
        )

        new_expiry = start + timedelta(days=selected["days"])

        con.execute("""
            UPDATE users
            SET plan=?, premium_until=?
            WHERE id=?
        """, (selected["name"], new_expiry.isoformat(), user_id))

    log_action("subscription_updated", f"User {user_id}: {plan}")

    return jsonify({
        "success": True,
        "premium_until": new_expiry.isoformat()
    })


# ---------- PLAN SETTINGS ----------

@app.route("/api/admin/plans", methods=["GET"])
@admin_required
def get_plans():
    with db() as con:
        rows = con.execute(
            "SELECT * FROM plans ORDER BY days"
        ).fetchall()

    return jsonify({"plans": [dict(row) for row in rows]})


@app.route("/api/admin/plans/<int:plan_id>", methods=["PATCH"])
@admin_required
@csrf_required
def update_plan(plan_id):
    data = request.get_json(silent=True) or {}

    price = data.get("price")
    active = data.get("active")

    if not isinstance(price, int) or price < 0:
        return jsonify({"error": "Invalid price."}), 400

    if active not in (True, False, 0, 1):
        return jsonify({"error": "Invalid active value."}), 400

    with db() as con:
        result = con.execute("""
            UPDATE plans SET price=?, active=?
            WHERE id=?
        """, (price, int(active), plan_id))

    if result.rowcount == 0:
        return jsonify({"error": "Plan not found."}), 404

    log_action("plan_updated", f"Plan {plan_id}")
    return jsonify({"success": True})


# ---------- PAYMENT SETTINGS ----------

@app.route("/api/admin/payment-settings", methods=["GET"])
@admin_required
def get_payment_settings():
    with db() as con:
        rows = con.execute("""
            SELECT key, value FROM settings
            WHERE key IN ('merchant_name', 'merchant_card', 'merchant_iban')
        """).fetchall()

    return jsonify({row["key"]: row["value"] for row in rows})


@app.route("/api/admin/payment-settings", methods=["POST"])
@admin_required
@csrf_required
def update_payment_settings():
    data = request.get_json(silent=True) or {}

    allowed = {
        "merchant_name",
        "merchant_card",
        "merchant_iban"
    }

    with db() as con:
        for key in allowed:
            if key in data:
                value = str(data[key]).strip()

                if len(value) > 100:
                    return jsonify({"error": "Setting is too long."}), 400

                con.execute("""
                    INSERT INTO settings(key, value)
                    VALUES(?,?)
                    ON CONFLICT(key) DO UPDATE SET value=excluded.value
                """, (key, value))

    log_action("payment_settings_updated", "Receiving account details changed")
    return jsonify({"success": True})


# ---------- ADMIN LOGS ----------

@app.route("/api/admin/logs")
@admin_required
def admin_logs():
    with db() as con:
        rows = con.execute("""
            SELECT * FROM admin_logs
            ORDER BY id DESC LIMIT 100
        """).fetchall()

    return jsonify({"logs": [dict(row) for row in rows]})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
