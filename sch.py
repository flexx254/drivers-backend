import importlib
import os
import hmac
import re
from datetime import date, datetime, timedelta
from functools import wraps
from collections import Counter
from html import escape
from types import SimpleNamespace

import bcrypt
from flask import g, jsonify, request
from flask_jwt_extended import (
    create_access_token,
    get_jwt,
    verify_jwt_in_request,
)

from sch_diary import register_diary
from sch_parents import register_parents
from sch_reset import register_reset
from sch_import import register_import
from sch_students import register_student_tools

# Used to keep login timing the same whether or not the email exists
_DUMMY_HASH = bcrypt.hashpw(b"school-dummy-password", bcrypt.gensalt(rounds=12))

ROLES = ("admin", "office", "teacher")


def register_school(app, supabase, limiter, send_email=None):

    SITE = os.getenv("SCHOOL_SITE_URL", "https://flexx254.github.io/school-management").rstrip("/")

    # ---------- public data ----------
    PUBLIC = {
        "school_announcements": ("id,title,body,created_at", "created_at", True),
        "school_teachers": ("id,full_name", "full_name", False),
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
    # School and parent tokens must never work on driver routes
    @app.before_request
    def school_block_school_tokens_elsewhere():
        if request.path.startswith("/school/"):
            return
        try:
            verify_jwt_in_request(optional=True)
            if get_jwt().get("scope") in ("school", "parent"):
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
                supabase.table("school_staff").select("id,role,teacher_id,status,must_change")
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
                # After an admin reset, the account can do nothing until the
                # person chooses their own password.
                if staff.get("must_change") and request.path not in ("/school/api/me", "/school/api/me/password"):
                    return jsonify(error="Please change your password first.", code="must_change"), 403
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

    # ---------- emergency password reset (from environment variables) ----------
    # Set SCHOOL_RESET_EMAIL and SCHOOL_RESET_PASSWORD in Render, redeploy,
    # sign in, choose a new password, then DELETE both variables.
    reset_email = os.getenv("SCHOOL_RESET_EMAIL", "").strip().lower()
    reset_pw = os.getenv("SCHOOL_RESET_PASSWORD", "")
    if reset_email and reset_pw:
        try:
            if 10 <= len(reset_pw) and len(reset_pw.encode()) <= 72:
                h = bcrypt.hashpw(reset_pw.encode(), bcrypt.gensalt(rounds=12)).decode()
                done = supabase.table("school_staff").update(
                    {"password_hash": h, "must_change": True, "status": "active"}
                ).eq("email", reset_email).execute().data
                app.logger.info("School password reset from environment" if done
                                else "School reset email not found")
        except Exception:
            app.logger.exception("School emergency reset failed")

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
            rows = public_rows("school_teachers", get_limit())
            subs = subject_names_by_teacher()
            return jsonify([
                {"id": r["id"], "full_name": r["full_name"],
                 "subject": ", ".join(sorted(n for _, n in subs.get(r["id"], [])))}
                for r in rows
            ])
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
                .select("id,role,status,must_change,password_hash")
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
        return jsonify(token=token, role=staff["role"], must_change=bool(staff["must_change"]))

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
                q = supabase.table(table).select("id", count="exact")
                if key == "students":
                    q = q.eq("status", "active")
                out[key] = q.limit(1).execute().count or 0
            return jsonify(out)
        except Exception:
            app.logger.exception("school stats failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- staff records (list, add, edit, delete) ----------
    # Only the fields listed here can ever be read or written.
    # "fks" lists fields that point at another table: (table, label column).
    # "contacts" lists (label, name field, phone field) groups: each group needs
    # both or neither, and at least one group must be complete.
    # Teachers have their own routes further down (sign-up account, subjects).
    RES = {
        "students": {
            "table": "school_students",
            "fields": {
                "admission_no": 20, "full_name": 100, "class_id": 20,
                "father_name": 100, "father_phone": 20,
                "mother_name": 100, "mother_phone": 20,
                "guardian_name": 100, "guardian_phone": 20,
                "email": 254,
            },
            "required": ["admission_no", "full_name"], "order": "full_name", "desc": False,
            "fks": {"class_id": ("school_classes", "name")},
            "contacts": [
                ("Father", "father_name", "father_phone"),
                ("Mother", "mother_name", "mother_phone"),
                ("Guardian", "guardian_name", "guardian_phone"),
            ],
        },
        "teachers": {
            "table": "school_teachers",
            "fields": {"full_name": 100, "phone": 20},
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
        contacts = cfg.get("contacts")
        if contacts:
            for label, nf, pf in contacts:
                if bool(out.get(nf)) != bool(out.get(pf)):
                    return None, label + ": enter both a name and a phone number."
            if not any(out.get(nf) and out.get(pf) for _, nf, pf in contacts):
                return None, "Enter at least one parent or guardian, with a phone number."
        return out, None

    # ---------- teachers: sign-up account and several subjects ----------
    def subject_names_by_teacher():
        links = fetch_all(
            lambda: supabase.table("school_teacher_subjects")
            .select("teacher_id,subject_id").order("teacher_id").order("subject_id")
        )
        names = {
            s["id"]: s["name"]
            for s in supabase.table("school_subjects").select("id,name").limit(1000).execute().data
        }
        out = {}
        for l in links:
            if l["subject_id"] in names:
                out.setdefault(l["teacher_id"], []).append((l["subject_id"], names[l["subject_id"]]))
        return out

    @app.get("/school/api/admin/teacher-accounts")
    @limiter.limit("30 per minute")
    @office_required
    def school_teacher_accounts():
        try:
            rows = (
                supabase.table("school_staff").select("id,email,status,teacher_id")
                .order("email").execute().data
            )
            return jsonify(rows)
        except Exception:
            app.logger.exception("school teacher accounts failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/admin/teachers")
    @limiter.limit("60 per minute")
    @office_required
    def school_teachers_admin():
        try:
            rows = (
                supabase.table("school_teachers").select("id,full_name,phone,created_at")
                .order("full_name").limit(500).execute().data
            )
            subs = subject_names_by_teacher()
            by_teacher = {
                a["teacher_id"]: a
                for a in supabase.table("school_staff").select("id,email,teacher_id").execute().data
                if a["teacher_id"]
            }
            for r in rows:
                s = sorted(subs.get(r["id"], []), key=lambda x: x[1])
                r["subject_ids"] = [i for i, _ in s]
                r["subject_names"] = ", ".join(n for _, n in s)
                a = by_teacher.get(r["id"])
                r["account_id"] = a["id"] if a else None
                r["account_name"] = a["email"] if a else None
            return jsonify(rows)
        except Exception:
            app.logger.exception("school teachers list failed")
            return jsonify(error="Service unavailable"), 503

    def save_teacher(rid):
        data = request.get_json(silent=True) or {}
        name = str(data.get("full_name") or "").strip()
        phone = str(data.get("phone") or "").strip()
        if not name or len(name) > 100:
            return jsonify(error="Full name is required (up to 100 characters)."), 400
        if phone and not re.fullmatch(r"[0-9+()\-\s]{5,20}", phone):
            return jsonify(error="Enter a valid phone number."), 400
        aid = data.get("account_id")
        if aid in ("", None):
            aid = None
        else:
            try:
                aid = int(aid)
            except (TypeError, ValueError):
                return jsonify(error="Choose a valid account."), 400
        raw = data.get("subject_ids") or []
        if not isinstance(raw, list) or len(raw) > 50:
            return jsonify(error="Choose valid subjects."), 400
        try:
            sids = {int(v) for v in raw}
        except (TypeError, ValueError):
            return jsonify(error="Choose valid subjects."), 400
        try:
            record = {"full_name": name, "phone": phone or None}
            if aid is not None:
                acc = (
                    supabase.table("school_staff").select("id,email,teacher_id")
                    .eq("id", aid).limit(1).execute().data
                )
                if not acc:
                    return jsonify(error="That account no longer exists."), 404
                if acc[0]["teacher_id"] and acc[0]["teacher_id"] != rid:
                    return jsonify(error="That account is already linked to another teacher."), 409
                record["email"] = acc[0]["email"]  # the sign-up email, filled in automatically
            if sids:
                found = {
                    r["id"]
                    for r in supabase.table("school_subjects").select("id")
                    .in_("id", sorted(sids)).execute().data
                }
                if found != sids:
                    return jsonify(error="One of the subjects no longer exists."), 400
            if rid is None:
                tid = supabase.table("school_teachers").insert(record).execute().data[0]["id"]
            else:
                done = supabase.table("school_teachers").update(record).eq("id", rid).execute().data
                if not done:
                    return jsonify(error="Not found"), 404
                tid = rid
            # link the chosen login to this teacher (and unlink any previous one)
            supabase.table("school_staff").update({"teacher_id": None}).eq("teacher_id", tid).execute()
            if aid is not None:
                supabase.table("school_staff").update({"teacher_id": tid}).eq("id", aid).execute()
            # replace the teacher's subjects
            supabase.table("school_teacher_subjects").delete().eq("teacher_id", tid).execute()
            if sids:
                supabase.table("school_teacher_subjects").insert(
                    [{"teacher_id": tid, "subject_id": s} for s in sorted(sids)]
                ).execute()
            return jsonify(id=tid), (201 if rid is None else 200)
        except Exception:
            app.logger.exception("school teacher save failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/admin/teachers")
    @limiter.limit("30 per minute")
    @office_required
    def school_teacher_create():
        return save_teacher(None)

    @app.put("/school/api/admin/teachers/<int:rid>")
    @limiter.limit("30 per minute")
    @office_required
    def school_teacher_update(rid):
        return save_teacher(rid)

    # ---------- the other records ----------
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
        if res == "students":
            cols += ",status"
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
            record, err = clean_record(cfg, request.get_json(silent=True) or {})
            if err:
                return jsonify(error=err), 400
            # Giving a student a class brings them back from "left school"
            if res == "students" and record.get("class_id") is not None:
                record.update({"status": "active", "left_on": None, "left_reason": None})
            row = supabase.table(cfg["table"]).update(record).eq("id", rid).execute().data
            if not row:
                return jsonify(error="Not found"), 404
            return jsonify(row[0])
        except Exception as e:
            if "duplicate" in str(e).lower():
                return jsonify(error="That already exists"), 409
            app.logger.exception("school update failed")
            return jsonify(error="Service unavailable"), 503

    @app.delete("/school/api/admin/<res>/<int:rid>")
    @limiter.limit("30 per minute")
    @admin_required
    def school_delete(res, rid):
        cfg = RES.get(res)
        if not cfg:
            return jsonify(error="Not found"), 404
        try:
            supabase.table(cfg["table"]).delete().eq("id", rid).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("school delete failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- which classes a teacher may open ----------
    # Worked out from Teaching assignments plus any class they lead.
    def teacher_class_map(tid, with_counts):
        asg = (
            supabase.table("school_teaching").select("subject_id,grade_id,class_id")
            .eq("teacher_id", tid).execute().data
        )
        subjects = {
            s["id"]: s["name"]
            for s in supabase.table("school_subjects").select("id,name").execute().data
        }
        classes = (
            supabase.table("school_classes").select("id,name,grade_id,teacher_id")
            .order("name").execute().data
        )
        counts = Counter()
        if with_counts:
            studs = fetch_all(lambda: supabase.table("school_students").select("class_id").order("id"))
            counts = Counter(s["class_id"] for s in studs if s["class_id"])
        found = {}

        def add(c, label):
            entry = found.setdefault(c["id"], {
                "id": c["id"], "name": c["name"], "subjects": [],
                "students": counts.get(c["id"], 0),
            })
            if label not in entry["subjects"]:
                entry["subjects"].append(label)

        for c in classes:
            if c["teacher_id"] == tid:
                add(c, "Class teacher")
        for a in asg:
            label = subjects.get(a["subject_id"], "Subject") if a["subject_id"] else "All subjects"
            for c in classes:
                if a["class_id"]:
                    hit = a["class_id"] == c["id"]
                else:
                    hit = c["grade_id"] == a["grade_id"]
                if hit:
                    add(c, label)
        return found

    def can_access_class(cid):
        s = g.staff
        if s["role"] in ("admin", "office"):
            return True
        if s["role"] == "teacher" and s["teacher_id"]:
            return cid in teacher_class_map(s["teacher_id"], False)
        return False

    @app.get("/school/api/me/classes")
    @limiter.limit("30 per minute")
    @school_required
    def school_my_classes():
        s = g.staff
        try:
            if not s["teacher_id"]:
                return jsonify(classes=[])
            found = teacher_class_map(s["teacher_id"], True)
            return jsonify(classes=sorted(found.values(), key=lambda e: e["name"]))
        except Exception:
            app.logger.exception("school my classes failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/admin/teachers/<int:tid>/classes")
    @limiter.limit("30 per minute")
    @office_required
    def school_teacher_classes(tid):
        try:
            t = (
                supabase.table("school_teachers").select("id,full_name")
                .eq("id", tid).limit(1).execute().data
            )
            if not t:
                return jsonify(error="Not found"), 404
            found = teacher_class_map(tid, True)
            return jsonify(teacher=t[0]["full_name"],
                           classes=sorted(found.values(), key=lambda e: e["name"]))
        except Exception:
            app.logger.exception("school teacher classes failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- classes and their students ----------
    def class_row(cid):
        r = (
            supabase.table("school_classes").select("id,name")
            .eq("id", cid).limit(1).execute().data
        )
        return r[0] if r else None

    # A student belongs to the class chosen when they were registered.
    # Every page that needs "who is in this class" uses this one function.
    # Students who have left school have no class, so they never appear here.
    def enrolled_students(cid):
        return (
            supabase.table("school_students").select("id,full_name")
            .eq("class_id", cid).order("full_name").execute().data
        )

    # Parent and guardian phone numbers for a class, so a teacher can follow
    # up an absence. Only reached after can_access_class() has passed.
    def class_contacts(cid):
        rows = (
            supabase.table("school_students")
            .select("id,father_name,father_phone,mother_name,mother_phone,guardian_name,guardian_phone")
            .eq("class_id", cid).execute().data
        )
        out = {}
        for r in rows:
            out[r["id"]] = [
                {"relation": rel, "name": r[n], "phone": r[p]}
                for rel, n, p in (
                    ("Father", "father_name", "father_phone"),
                    ("Mother", "mother_name", "mother_phone"),
                    ("Guardian", "guardian_name", "guardian_phone"),
                )
                if r.get(n) and r.get(p)
            ]
        return out

    @app.get("/school/api/admin/classes/<int:cid>/students")
    @limiter.limit("60 per minute")
    @school_required
    def school_roster(cid):
        try:
            if not can_access_class(cid):
                return jsonify(error="That class isn't one of yours"), 403
            cls = class_row(cid)
            if not cls:
                return jsonify(error="Not found"), 404
            contacts = class_contacts(cid)
            students = [dict(s, contacts=contacts.get(s["id"], [])) for s in enrolled_students(cid)]
            return jsonify(id=cls["id"], name=cls["name"], students=students)
        except Exception:
            app.logger.exception("school roster failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- attendance ----------
    STATUSES = ("present", "late", "absent")

    def parse_day(s):
        try:
            return datetime.strptime(str(s), "%Y-%m-%d").date()
        except ValueError:
            return None

    @app.get("/school/api/admin/classes/<int:cid>/attendance")
    @limiter.limit("60 per minute")
    @school_required
    def school_register_get(cid):
        day = parse_day(request.args.get("day"))
        if not day:
            return jsonify(error="Choose a valid date"), 400
        try:
            if not can_access_class(cid):
                return jsonify(error="That class isn't one of yours"), 403
            cls = class_row(cid)
            if not cls:
                return jsonify(error="Not found"), 404
            students = enrolled_students(cid)
            marks = {}
            if students:
                recs = (
                    supabase.table("school_attendance")
                    .select("student_id,status,reason,excused")
                    .eq("class_id", cid).eq("day", day.isoformat()).execute().data
                )
                marks = {r["student_id"]: r for r in recs}
            contacts = class_contacts(cid)
            out = []
            for s in students:
                m = marks.get(s["id"])
                out.append(dict(
                    s,
                    status=m["status"] if m else None,
                    reason=(m["reason"] or "") if m else "",
                    excused=bool(m["excused"]) if m else False,
                    contacts=contacts.get(s["id"], []),
                ))
            return jsonify(name=cls["name"], students=out, taken=bool(marks))
        except Exception:
            app.logger.exception("school register load failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/admin/classes/<int:cid>/attendance")
    @limiter.limit("30 per minute")
    @school_required
    def school_register_save(cid):
        data = request.get_json(silent=True) or {}
        day = parse_day(data.get("day"))
        marks = data.get("marks")
        if not day or not isinstance(marks, dict) or not marks:
            return jsonify(error="Choose a date and mark the students"), 400
        if day > date.today() + timedelta(days=1):
            return jsonify(error="You can't take the register for a future day"), 400
        if day.weekday() > 4:
            return jsonify(error="School days are Monday to Friday"), 400
        try:
            if not can_access_class(cid):
                return jsonify(error="That class isn't one of yours"), 403
            valid_ids = {s["id"] for s in enrolled_students(cid)}
            rows = []
            for k, v in marks.items():
                try:
                    sid = int(k)
                except ValueError:
                    return jsonify(error="Invalid student"), 400
                if isinstance(v, str):
                    v = {"status": v}
                if not isinstance(v, dict):
                    return jsonify(error="Invalid mark"), 400
                status = v.get("status")
                if sid not in valid_ids or status not in STATUSES:
                    return jsonify(error="Invalid student or status"), 400
                reason = str(v.get("reason") or "").strip()
                if len(reason) > 200:
                    return jsonify(error="A reason can be at most 200 characters"), 400
                if status == "present":
                    reason = ""
                rows.append({
                    "student_id": sid, "class_id": cid, "day": day.isoformat(),
                    "status": status, "reason": reason or None,
                    "excused": v.get("excused") is True and status == "absent",
                })
            supabase.table("school_attendance").upsert(
                rows, on_conflict="student_id,day"
            ).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("school register save failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/admin/classes/<int:cid>/attendance/summary")
    @limiter.limit("30 per minute")
    @school_required
    def school_att_summary(cid):
        term_id = request.args.get("term", type=int)
        if term_id is None:
            return jsonify(error="Choose a term"), 400
        try:
            if not can_access_class(cid):
                return jsonify(error="That class isn't one of yours"), 403
            t = (
                supabase.table("school_terms").select("name,start_date,end_date")
                .eq("id", term_id).limit(1).execute().data
            )
            if not t:
                return jsonify(error="Term not found"), 404
            t = t[0]
            recs = fetch_all(
                lambda: supabase.table("school_attendance")
                .select("student_id,day,status,excused")
                .eq("class_id", cid)
                .gte("day", t["start_date"]).lte("day", t["end_date"])
                .order("day").order("id")
            )
            days = {r["day"] for r in recs}
            out = []
            for s in enrolled_students(cid):
                mine_rows = [r for r in recs if r["student_id"] == s["id"]]
                mine = [r["status"] for r in mine_rows]
                present = mine.count("present")
                late = mine.count("late")
                absent = mine.count("absent")
                excused = sum(
                    1 for r in mine_rows if r["status"] == "absent" and r.get("excused")
                )
                pct = round((present + late) * 100 / len(days), 1) if days else None
                out.append(dict(s, present=present, late=late, absent=absent,
                                excused=excused, percent=pct))
            return jsonify(term=t["name"], start=t["start_date"], end=t["end_date"],
                           days=len(days), students=out)
        except Exception:
            app.logger.exception("school attendance summary failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- admin only ----------
    @app.get("/school/api/sys/overview")
    @limiter.limit("30 per minute")
    @admin_required
    def school_overview():
        day = parse_day(request.args.get("day"))
        if not day:
            return jsonify(error="Choose a valid date"), 400
        try:
            classes = supabase.table("school_classes").select("id,name").order("name").execute().data
            studs = fetch_all(lambda: supabase.table("school_students").select("class_id").order("id"))
            sizes = Counter(s["class_id"] for s in studs if s["class_id"])
            recs = fetch_all(
                lambda: supabase.table("school_attendance").select("class_id,status")
                .eq("day", day.isoformat()).order("id")
            )
            per = {}
            for r in recs:
                per.setdefault(r["class_id"], Counter())[r["status"]] += 1
            out = []
            for c in classes:
                k = per.get(c["id"], Counter())
                out.append({
                    "id": c["id"], "name": c["name"], "students": sizes.get(c["id"], 0),
                    "present": k["present"], "late": k["late"], "absent": k["absent"],
                    "taken": bool(k),
                })
            return jsonify(day=day.isoformat(), classes=out)
        except Exception:
            app.logger.exception("school overview failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/sys/term-overview")
    @limiter.limit("30 per minute")
    @admin_required
    def school_term_overview():
        term_id = request.args.get("term", type=int)
        if term_id is None:
            return jsonify(error="Choose a term"), 400
        try:
            t = (
                supabase.table("school_terms").select("name,start_date,end_date")
                .eq("id", term_id).limit(1).execute().data
            )
            if not t:
                return jsonify(error="Term not found"), 404
            t = t[0]
            classes = supabase.table("school_classes").select("id,name").order("name").execute().data
            recs = fetch_all(
                lambda: supabase.table("school_attendance").select("class_id,day,status")
                .gte("day", t["start_date"]).lte("day", t["end_date"]).order("id")
            )
            per = {}
            for r in recs:
                p = per.setdefault(r["class_id"], {"days": set(), "marks": 0, "attended": 0})
                p["days"].add(r["day"])
                p["marks"] += 1
                if r["status"] in ("present", "late"):
                    p["attended"] += 1
            out = []
            for c in classes:
                p = per.get(c["id"])
                pct = round(p["attended"] * 100 / p["marks"], 1) if p and p["marks"] else None
                out.append({"id": c["id"], "name": c["name"],
                            "days": len(p["days"]) if p else 0, "percent": pct})
            return jsonify(term=t["name"], start=t["start_date"], end=t["end_date"], classes=out)
        except Exception:
            app.logger.exception("school term overview failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/sys/staff")
    @limiter.limit("30 per minute")
    @admin_required
    def school_staff_list():
        try:
            rows = (
                supabase.table("school_staff")
                .select("id,email,role,teacher_id,status,created_at")
                .order("created_at").execute().data
            )
            names = {
                t["id"]: t["full_name"]
                for t in supabase.table("school_teachers")
                .select("id,full_name").limit(1000).execute().data
            }
            for r in rows:
                r["me"] = r["id"] == g.staff["id"]
                r["teacher_name"] = names.get(r["teacher_id"])
            return jsonify(rows)
        except Exception:
            app.logger.exception("school staff list failed")
            return jsonify(error="Service unavailable"), 503

    @app.put("/school/api/sys/staff/<int:sid>")
    @limiter.limit("30 per minute")
    @admin_required
    def school_staff_update(sid):
        if sid == g.staff["id"]:
            return jsonify(error="You can't change your own account here"), 400
        data = request.get_json(silent=True) or {}
        role = data.get("role")
        if role not in ROLES:
            return jsonify(error="Invalid role"), 400
        status = data.get("status")
        if status not in (None, "active"):
            return jsonify(error="Invalid status"), 400
        tid = data.get("teacher_id")
        if tid in ("", None):
            tid = None
        else:
            try:
                tid = int(tid)
            except (TypeError, ValueError):
                return jsonify(error="Invalid teacher"), 400
        try:
            prev = (
                supabase.table("school_staff").select("email,status")
                .eq("id", sid).limit(1).execute().data
            )
            if not prev:
                return jsonify(error="Not found"), 404
            if tid is not None and not supabase.table("school_teachers").select("id").eq("id", tid).limit(1).execute().data:
                return jsonify(error="That teacher no longer exists"), 404
            changes = {"role": role, "teacher_id": tid}
            if status:
                changes["status"] = status
            done = supabase.table("school_staff").update(changes).eq("id", sid).execute().data
            if not done:
                return jsonify(error="Not found"), 404
            if status == "active" and prev[0]["status"] == "pending" and send_email:
                try:
                    send_email(
                        prev[0]["email"],
                        "Your school account has been approved",
                        "<p>Your account has been approved by an admin.</p>"
                        '<p>You can now sign in: <a href="' + SITE + '/login.html">'
                        + SITE + "/login.html</a></p>",
                    )
                except Exception:
                    app.logger.exception("school approval email failed")
            return jsonify(ok=True)
        except Exception as e:
            if "duplicate" in str(e).lower():
                return jsonify(error="That teacher is already linked to another account"), 409
            app.logger.exception("school staff update failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/sys/staff/<int:sid>/password")
    @limiter.limit("10 per minute")
    @admin_required
    def school_staff_password(sid):
        pw = str((request.get_json(silent=True) or {}).get("password", ""))
        if not strong_password(pw):
            return jsonify(error="Use 10+ characters with upper case, lower case and a number"), 400
        try:
            h = bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=12)).decode()
            # Someone else's password was set by an admin, so they must choose their own
            done = supabase.table("school_staff").update(
                {"password_hash": h, "must_change": sid != g.staff["id"]}
            ).eq("id", sid).execute().data
            if not done:
                return jsonify(error="Not found"), 404
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("school staff password failed")
            return jsonify(error="Service unavailable"), 503

    @app.delete("/school/api/sys/staff/<int:sid>")
    @limiter.limit("10 per minute")
    @admin_required
    def school_staff_delete(sid):
        if sid == g.staff["id"]:
            return jsonify(error="You can't remove your own account"), 400
        try:
            supabase.table("school_staff").delete().eq("id", sid).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("school staff delete failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- homework diary and absence log (sch_diary.py) ----------
    register_diary(app, supabase, limiter, school_required,
                   class_row, enrolled_students, parse_day, can_access_class)

    # ---------- parents portal (sch_parents.py) ----------
    register_parents(app, supabase, limiter, office_required, strong_password, fetch_all)

    # ---------- password reset (sch_reset.py) ----------
    register_reset(app, supabase, limiter, send_email, school_required, office_required, strong_password)

    # ---------- student import (sch_import.py) ----------
    register_import(app, supabase, limiter, office_required, clean_record, RES["students"], fetch_all)

    # ---------- move, promote and "left school" (sch_students.py) ----------
    register_student_tools(app, supabase, limiter, office_required, parse_day)

    # ---------- optional feature modules (fees, report cards) ----------
    # Each module defines register(app, supabase, limiter, ctx). A module that
    # is not installed yet is skipped, and a bug inside one module is logged
    # instead of stopping the whole app (and the driver routes with it).
    ctx = SimpleNamespace(
        school_required=school_required, office_required=office_required,
        admin_required=admin_required, strong_password=strong_password,
        fetch_all=fetch_all, parse_day=parse_day, can_access_class=can_access_class,
        class_row=class_row, enrolled_students=enrolled_students,
        send_email=send_email, clean_record=clean_record, RES=RES,
    )
    for module_name in ("sch_fees", "sch_reports"):
        try:
            module = importlib.import_module(module_name)
        except ModuleNotFoundError as e:
            if e.name == module_name:
                app.logger.info("School module %s is not installed yet", module_name)
            else:
                app.logger.exception("School module %s failed to load", module_name)
            continue
        except Exception:
            app.logger.exception("School module %s failed to load", module_name)
            continue
        try:
            module.register(app, supabase, limiter, ctx)
        except Exception:
            app.logger.exception("School module %s failed to register", module_name)
