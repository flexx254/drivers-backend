import os
import hmac
import re
from datetime import date, datetime, timedelta
from functools import wraps
from collections import Counter
from html import escape

import bcrypt
from flask import g, jsonify, request
from flask_jwt_extended import (
    create_access_token,
    get_jwt,
    verify_jwt_in_request,
)

from sch_diary import register_diary

# Used to keep login timing the same whether or not the email exists
_DUMMY_HASH = bcrypt.hashpw(b"school-dummy-password", bcrypt.gensalt(rounds=12))

ROLES = ("admin", "office", "teacher")


def register_school(app, supabase, limiter, send_email=None):

    SITE = os.getenv("SCHOOL_SITE_URL", "https://flexx254.github.io/school-management").rstrip("/")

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

    def fetch_all(build):
        rows, start = [], 0
        while True:
            chunk = build().range(start, start + 999).execute().data
            rows += chunk
            if len(chunk) < 1000:
                return rows
            start += 1000

    # ---------- email (reuses the Mailjet function from app.py) ----------
    def notify_admins(subject, body_html):
        if not send_email:
            return
        try:
            admins = (
                supabase.table("school_staff").select("email")
                .eq("role", "admin").eq("status", "active").execute().data
            )
            for a in admins:
                send_email(a["email"], subject, body_html)
        except Exception:
            app.logger.exception("school admin email failed")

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

    # Every school request re-reads the account from the database, so a
    # removed, pending or changed account loses access straight away.
    def load_staff():
        verify_jwt_in_request()
        claims = get_jwt()
        if claims.get("scope") != "school":
            return None
        try:
            sid = int(str(claims.get("sub", "")).split(":", 1)[1])
            rows = (
                supabase.table("school_staff").select("id,role,teacher_id,status")
                .eq("id", sid).limit(1).execute().data
            )
        except Exception:
            return None
        if not rows or rows[0]["status"] != "active":
            return None
        return rows[0]

    def guard(roles):
        def deco(f):
            @wraps(f)
            def wrapper(*a, **k):
                staff = load_staff()
                if not staff:
                    return jsonify(error="Forbidden"), 403
                if roles and staff["role"] not in roles:
                    return jsonify(error="Your account can't do this"), 403
                g.staff = staff
                return f(*a, **k)
            return wrapper
        return deco

    school_required = guard(None)                  # any signed-in, approved account
    office_required = guard(("admin", "office"))   # office and admin
    admin_required = guard(("admin",))             # admin only

    # ---------- security headers ----------
    @app.after_request
    def school_security_headers(resp):
        if request.path.startswith("/school/"):
            resp.headers["X-Content-Type-Options"] = "nosniff"
            resp.headers["Referrer-Policy"] = "no-referrer"
            if request.path not in (
                "/school/api/news",
                "/school/api/teachers",
                "/school/api/classes",
            ):
                resp.headers["Cache-Control"] = "no-store"
        return resp

    # ---------- first admin (from environment variables) ----------
    admin_email = os.getenv("SCHOOL_ADMIN_EMAIL", "").strip().lower()
    admin_pw = os.getenv("SCHOOL_ADMIN_PASSWORD", "")
    if admin_email and admin_pw:
        try:
            exists = supabase.table("school_staff").select("id").limit(1).execute().data
            if not exists and 10 <= len(admin_pw) and len(admin_pw.encode()) <= 72:
                h = bcrypt.hashpw(admin_pw.encode(), bcrypt.gensalt(rounds=12)).decode()
                supabase.table("school_staff").insert(
                    {"email": admin_email, "password_hash": h, "role": "admin", "status": "active"}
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

    @app.get("/school/api/classes")
    @limiter.limit("60 per minute")
    def school_classes_public():
        try:
            rows = (
                supabase.table("school_classes")
                .select("id,name,teacher_id,room,schedule")
                .order("name").limit(get_limit()).execute().data
            )
            names = {
                t["id"]: t["full_name"]
                for t in supabase.table("school_teachers")
                .select("id,full_name").limit(1000).execute().data
            }
            return jsonify([
                {"id": r["id"], "name": r["name"],
                 "teacher": names.get(r["teacher_id"], ""),
                 "room": r["room"], "schedule": r["schedule"]}
                for r in rows
            ])
        except Exception:
            app.logger.exception("school classes failed")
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
                .select("id,role,status,password_hash")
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

        # Only someone who knows the password learns the account is waiting
        if staff["status"] != "active":
            return jsonify(error="Your account is waiting for an admin to approve it."), 403

        # The role in the token is only used to tidy the screens.
        # The server always re-checks the database.
        token = create_access_token(
            identity="school:" + str(staff["id"]),
            additional_claims={"scope": "school", "role": staff["role"]},
            expires_delta=timedelta(hours=1),
        )
        return jsonify(token=token, role=staff["role"])

    # ---------- who am I ----------
    @app.get("/school/api/me")
    @limiter.limit("60 per minute")
    @school_required
    def school_me():
        s = g.staff
        name = None
        try:
            if s["teacher_id"]:
                t = (
                    supabase.table("school_teachers").select("full_name")
                    .eq("id", s["teacher_id"]).limit(1).execute().data
                )
                name = t[0]["full_name"] if t else None
            return jsonify(role=s["role"], teacher=name, linked=bool(s["teacher_id"]))
        except Exception:
            app.logger.exception("school me failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- sign up (needs the staff code, then admin approval) ----------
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
            first = not supabase.table("school_staff").select("id").limit(1).execute().data
            # The first account is the admin and starts active. Everyone else
            # starts as a pending teacher until an admin approves them.
            role = "admin" if first else "teacher"
            status = "active" if first else "pending"
            h = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
            supabase.table("school_staff").insert(
                {"email": email, "password_hash": h, "role": role, "status": status}
            ).execute()
            if status == "pending":
                notify_admins(
                    "A new school sign-up needs your approval",
                    "<p><b>" + escape(email) + "</b> has signed up for the school system.</p>"
                    "<p>Review and approve or reject the account on the Admin page: "
                    '<a href="' + SITE + '/admin.html">' + SITE + "/admin.html</a></p>",
                )
            return jsonify(ok=True, role=role, status=status), 201
        except Exception:
            app.logger.exception("school signup failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- staff dashboard ----------
    SCHOOL_TABLES = {
        "students": "school_students",
        "teachers": "school_teachers",
        "classes": "school_classes",
        "news": "school_announcements",
    }

    @app.get("/school/api/stats")
    @limiter.limit("60 per minute")
    @office_required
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

    # ---------- staff records (list, add, edit, delete) ----------
    # Only the fields listed here can ever be read or written.
    # "fks" lists fields that point at another table: (table, label column).
    RES = {
        "students": {
            "table": "school_students",
            "fields": {"admission_no": 20, "full_name": 100, "class_id": 20, "guardian_phone": 20, "email": 254},
            "required": ["admission_no", "full_name"], "order": "full_name", "desc": False,
            "fks": {"class_id": ("school_classes", "name")},
        },
        "teachers": {
            "table": "school_teachers",
            "fields": {"full_name": 100, "subject": 60, "email": 254, "phone": 20},
            "required": ["full_name"], "order": "full_name", "desc": False,
        },
        "classes": {
            "table": "school_classes",
            "fields": {"name": 100, "grade_id": 20, "teacher_id": 20, "room": 30, "schedule": 100},
            "required": ["name"], "order": "name", "desc": False,
            "fks": {
                "grade_id": ("school_grades", "name"),
                "teacher_id": ("school_teachers", "full_name"),
            },
        },
        "grades": {
            "table": "school_grades",
            "fields": {"name": 40},
            "required": ["name"], "order": "id", "desc": False,
        },
        "subjects": {
            "table": "school_subjects",
            "fields": {"name": 60},
            "required": ["name"], "order": "name", "desc": False,
        },
        "teaching": {
            "table": "school_teaching",
            "fields": {"teacher_id": 20, "subject_id": 20, "grade_id": 20, "class_id": 20},
            "required": ["teacher_id", "grade_id"], "order": "created_at", "desc": True,
            "fks": {
                "teacher_id": ("school_teachers", "full_name"),
                "subject_id": ("school_subjects", "name"),
                "grade_id": ("school_grades", "name"),
                "class_id": ("school_classes", "name"),
            },
        },
        "news": {
            "table": "school_announcements",
            "fields": {"title": 150, "body": 2000},
            "required": ["title"], "order": "created_at", "desc": True,
        },
        "terms": {
            "table": "school_terms",
            "fields": {"name": 60, "start_date": 10, "end_date": 10},
            "required": ["name", "start_date", "end_date"], "order": "start_date", "desc": True,
        },
    }

    def clean_record(cfg, data):
        out = {}
        fks = cfg.get("fks", {})
        for field, mx in cfg["fields"].items():
            v = data.get(field)
            v = "" if v is None else str(v).strip()
            label = re.sub(r"_id$", "", field).replace("_", " ").capitalize()
            if len(v) > mx:
                return None, label + " is too long (max " + str(mx) + ")."
            if field in fks:
                if not v:
                    if field in cfg["required"]:
                        return None, label + " is required."
                    out[field] = None
                    continue
                if not re.fullmatch(r"[0-9]{1,18}", v):
                    return None, "Choose a valid " + label.lower() + "."
                found = (
                    supabase.table(fks[field][0]).select("id")
                    .eq("id", int(v)).limit(1).execute().data
                )
                if not found:
                    return None, "That " + label.lower() + " no longer exists."
                out[field] = int(v)
                continue
            if field in cfg["required"] and not v:
                return None, label + " is required."
            if field == "admission_no" and v and not re.fullmatch(r"[A-Za-z0-9/\-]{1,20}", v):
                return None, "Use letters, numbers, / or - only."
            if field == "email" and v and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", v):
                return None, "Enter a valid email address."
            if "phone" in field and v and not re.fullmatch(r"[0-9+()\-\s]{5,20}", v):
                return None, "Enter a valid phone number."
            if field.endswith("_date") and v:
                try:
                    datetime.strptime(v, "%Y-%m-%d")
                except ValueError:
                    return None, label + " must be a valid date."
            out[field] = v or None
        if out.get("start_date") and out.get("end_date") and out["end_date"] < out["start_date"]:
            return None, "The closing day must come after the opening day."
        return out, None

    @app.get("/school/api/admin/<res>")
    @limiter.limit("60 per minute")
    @school_required
    def school_list(res):
        cfg = RES.get(res)
        if not cfg:
            return jsonify(error="Not found"), 404
        # Teachers may only read the lists their pages need
        if g.staff["role"] == "teacher" and res not in ("subjects", "terms"):
            return jsonify(error="Your account can't do this"), 403
        cols = "id," + ",".join(cfg["fields"])
        if res != "terms":
            cols += ",created_at"
        try:
            rows = (
                supabase.table(cfg["table"]).select(cols)
                .order(cfg["order"], desc=cfg["desc"]).limit(500)
                .execute().data
            )
            for field, (tbl, col) in cfg.get("fks", {}).items():
                names = {
                    r["id"]: r[col]
                    for r in supabase.table(tbl).select("id," + col).limit(1000).execute().data
                }
                key = re.sub(r"_id$", "", field) + "_name"
                for r in rows:
                    r[key] = names.get(r.get(field))
            return jsonify(rows)
        except Exception:
            app.logger.exception("school list failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/admin/<res>")
    @limiter.limit("30 per minute")
    @office_required
    def school_create(res):
        cfg = RES.get(res)
        if not cfg:
            return jsonify(error="Not found"), 404
        if res == "terms" and g.staff["role"] != "admin":
            return jsonify(error="Only an admin can change terms"), 403
        try:
            record, err = clean_record(cfg, request.get_json(silent=True) or {})
            if err:
                return jsonify(error=err), 400
            row = supabase.table(cfg["table"]).insert(record).execute().data
            return jsonify(row[0] if row else {}), 201
        except Exception as e:
            if "duplicate" in str(e).lower():
                return jsonify(error="That already exists"), 409
            app.logger.exception("school create failed")
            return jsonify(error="Service unavailable"), 503

    @app.put("/school/api/admin/<res>/<int:rid>")
    @limiter.limit("30 per minute")
    @office_required
    def school_update(res, rid):
        cfg = RES.get(res)
        if not cfg:
            return jsonify(error="Not found"), 404
        if res == "terms" and g.staff["role"] != "admin":
            return jsonify(error="Only an admin can change terms"), 403
        try:
            record, err = clean_record(cfg, request.get_json(silent=True
