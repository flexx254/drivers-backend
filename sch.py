import os
import hmac
import re
from datetime import timedelta
from functools import wraps

import bcrypt
from flask import jsonify, request
from flask_jwt_extended import (
    create_access_token,
    get_jwt,
    verify_jwt_in_request,
)

# Used to keep login timing the same whether or not the email exists
_DUMMY_HASH = bcrypt.hashpw(b"school-dummy-password", bcrypt.gensalt(rounds=12))


def register_school(app, supabase, limiter):

    # ---------- public data ----------
    PUBLIC = {
        "school_announcements": ("id,title,body,created_at", "created_at", True),
        "school_teachers": ("id,full_name,subject", "full_name", False),
    }

    def public_rows(table, limit):
        cols, order, desc = PUBLIC[table]
        return (
            supabase.table(table)
            .select(cols)
            .order(order, desc=desc)
            .limit(limit)
            .execute()
            .data
        )

    def get_limit():
        n = request.args.get("limit", type=int)
        return max(1, min(n, 50)) if n else 50

    # ---------- token guards ----------
    # School tokens must never work on driver routes
    @app.before_request
    def school_block_school_tokens_elsewhere():
        if request.path.startswith("/school/"):
            return
        try:
            verify_jwt_in_request(optional=True)
            if get_jwt().get("scope") == "school":
                return jsonify(error="Forbidden"), 403
        except Exception:
            pass

    def school_required(f):
        @wraps(f)
        def wrapper(*a, **k):
            verify_jwt_in_request()
            if get_jwt().get("scope") != "school":
                return jsonify(error="Forbidden"), 403
            return f(*a, **k)
        return wrapper

    # ---------- first admin (from environment variables) ----------
    admin_email = os.getenv("SCHOOL_ADMIN_EMAIL", "").strip().lower()
    admin_pw = os.getenv("SCHOOL_ADMIN_PASSWORD", "")
    if admin_email and admin_pw:
        try:
            exists = supabase.table("school_staff").select("id").limit(1).execute().data
            if not exists and 10 <= len(admin_pw) and len(admin_pw.encode()) <= 72:
                h = bcrypt.hashpw(admin_pw.encode(), bcrypt.gensalt(rounds=12)).decode()
                supabase.table("school_staff").insert(
                    {"email": admin_email, "password_hash": h, "role": "admin"}
                ).execute()
                app.logger.info("School admin created")
        except Exception:
            app.logger.exception("School admin setup failed")

    # ---------- public routes ----------
    @app.get("/school/api/news")
    @limiter.limit("60 per minute")
    def school_news():
        try:
            return jsonify(public_rows("school_announcements", get_limit()))
        except Exception:
            app.logger.exception("school news failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/teachers")
    @limiter.limit("60 per minute")
    def school_teachers():
        try:
            return jsonify(public_rows("school_teachers", get_limit()))
        except Exception:
            app.logger.exception("school teachers failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- login ----------
    @app.post("/school/api/login")
    @limiter.limit("5 per minute")
    def school_login():
        data = request.get_json(silent=True) or {}
        email = str(data.get("email", "")).strip().lower()[:254]
        password = str(data.get("password", ""))
        bad = jsonify(error="Invalid email or password"), 401

        if not email or not password or len(password.encode()) > 72:
            return bad

        try:
            rows = (
                supabase.table("school_staff")
                .select("id,role,password_hash")
                .eq("email", email)
                .limit(1)
                .execute()
                .data
            )
        except Exception:
            app.logger.exception("school login lookup failed")
            return jsonify(error="Service unavailable"), 503

        staff = rows[0] if rows else None
        stored = staff["password_hash"].encode() if staff else _DUMMY_HASH
        try:
            ok = bcrypt.checkpw(password.encode(), stored)
        except ValueError:
            ok = False

        if not (staff and ok):
            return bad

        token = create_access_token(
            identity="school:" + str(staff["id"]),
            additional_claims={"scope": "school", "role": staff["role"]},
            expires_delta=timedelta(hours=1),
        )
        return jsonify(token=token, role=staff["role"])

    # ---------- check a token ----------
    @app.get("/school/api/me")
    @limiter.limit("60 per minute")
    @school_required
    def school_me():
        return jsonify(role=get_jwt().get("role"))

    # ---------- staff dashboard ----------
    SCHOOL_TABLES = {
        "students": "school_students",
        "teachers": "school_teachers",
        "classes": "school_classes",
        "news": "school_announcements",
    }

    @app.get("/school/api/stats")
    @limiter.limit("60 per minute")
    @school_required
    def school_stats():
        try:
            out = {}
            for key, table in SCHOOL_TABLES.items():
                res = supabase.table(table).select("id", count="exact").limit(1).execute()
                out[key] = res.count or 0
            return jsonify(out)
        except Exception:
            app.logger.exception("school stats failed")
            return jsonify(error="Service unavailable"), 503
        # ---------- sign up (needs the staff code) ----------
    def strong_password(p):
        return bool(
            len(p) >= 10
            and len(p.encode()) <= 72
            and re.search(r"[A-Z]", p)
            and re.search(r"[a-z]", p)
            and re.search(r"[0-9]", p)
        )

    @app.post("/school/api/signup")
    @limiter.limit("5 per hour")
    def school_signup():
        code = os.getenv("SCHOOL_SIGNUP_CODE", "")
        data = request.get_json(silent=True) or {}
        email = str(data.get("email", "")).strip().lower()[:254]
        password = str(data.get("password", ""))
        given = str(data.get("code", ""))

        # Closed unless a code is set in Render and the visitor knows it
        if not code or not hmac.compare_digest(given.encode(), code.encode()):
            return jsonify(error="Sign-up is not available with that code"), 403
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            return jsonify(error="Enter a valid email address"), 400
        if not strong_password(password):
            return jsonify(error="Use 10+ characters with upper case, lower case and a number"), 400

        try:
            dup = supabase.table("school_staff").select("id").eq("email", email).limit(1).execute().data
            if dup:
                return jsonify(error="That email is already registered"), 409
            any_staff = supabase.table("school_staff").select("id").limit(1).execute().data
            role = "staff" if any_staff else "admin"
            h = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
            supabase.table("school_staff").insert(
                {"email": email, "password_hash": h, "role": role}
            ).execute()
            return jsonify(ok=True, role=role), 201
        except Exception:
            app.logger.exception("school signup failed")
            return jsonify(error="Service unavailable"), 503
