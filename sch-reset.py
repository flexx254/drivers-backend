import hashlib
import hmac
import re
import secrets
from datetime import timedelta
from html import escape

import bcrypt
from flask import g, jsonify, request

from sch_parents import norm_phone, now_utc, stamp

CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
MAX_ATTEMPTS = 5
FAIL = "That code didn't work. It may have expired. Ask for a new one."
WEAK = "Use 10+ characters with upper case, lower case and a number"


def register_reset(app, supabase, limiter, send_email, school_required, office_required, strong_password):

    pepper = app.config["JWT_SECRET_KEY"].encode()

    def hash_code(code):
        clean = re.sub(r"[^A-Z0-9]", "", str(code or "").upper())
        return hmac.new(pepper, clean.encode(), hashlib.sha256).hexdigest(), len(clean)

    def issue(kind, owner_id, hours):
        now = now_utc()
        # any older unused code stops working
        supabase.table("school_resets").update({"used_at": stamp(now)}) \
            .eq("kind", kind).eq("owner_id", owner_id).is_("used_at", "null").execute()
        code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(8))
        h, _ = hash_code(code)
        supabase.table("school_resets").insert({
            "kind": kind, "owner_id": owner_id, "code_hash": h,
            "expires_at": stamp(now + timedelta(hours=hours)),
        }).execute()
        return code[:4] + "-" + code[4:]

    def redeem(kind, owner_id, code):
        h, n = hash_code(code)
        now = stamp(now_utc())
        rows = (
            supabase.table("school_resets").select("id,code_hash,attempts")
            .eq("kind", kind).eq("owner_id", owner_id).is_("used_at", "null")
            .gt("expires_at", now).execute().data
        )
        hit = next((r for r in rows if n == 8 and hmac.compare_digest(r["code_hash"], h)), None)
        if not hit:
            for r in rows:
                a = r["attempts"] + 1
                changes = {"attempts": a}
                if a >= MAX_ATTEMPTS:
                    changes["used_at"] = now
                supabase.table("school_resets").update(changes).eq("id", r["id"]).execute()
            return False
        supabase.table("school_resets").update({"used_at": now}) \
            .eq("kind", kind).eq("owner_id", owner_id).is_("used_at", "null").execute()
        return True

    def hash_pw(pw):
        return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=12)).decode()

    # ---------- staff: change my own password ----------
    @app.post("/school/api/me/password")
    @limiter.limit("5 per minute")
    @school_required
    def school_change_password():
        data = request.get_json(silent=True) or {}
        current = str(data.get("current", ""))
        new = str(data.get("password", ""))
        if not current or len(current.encode()) > 72:
            return jsonify(error="Enter your current password."), 400
        if not strong_password(new):
            return jsonify(error=WEAK), 400
        if new == current:
            return jsonify(error="Choose a different password from the current one."), 400
        try:
            row = (
                supabase.table("school_staff").select("password_hash")
                .eq("id", g.staff["id"]).limit(1).execute().data
            )
            if not row or not bcrypt.checkpw(current.encode(), row[0]["password_hash"].encode()):
                return jsonify(error="Your current password is wrong."), 400
            supabase.table("school_staff").update(
                {"password_hash": hash_pw(new), "must_change": False}
            ).eq("id", g.staff["id"]).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("school change password failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- staff: forgot password (emailed code) ----------
    @app.post("/school/api/forgot")
    @limiter.limit("5 per hour")
    def school_forgot():
        email = str((request.get_json(silent=True) or {}).get("email", "")).strip().lower()[:254]
        generic = jsonify(ok=True)  # same answer whether or not the email exists
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            return generic
        try:
            rows = (
                supabase.table("school_staff").select("id")
                .eq("email", email).eq("status", "active").limit(1).execute().data
            )
            if rows and send_email:
                recent = (
                    supabase.table("school_resets").select("id")
                    .eq("kind", "staff").eq("owner_id", rows[0]["id"])
                    .gt("created_at", stamp(now_utc() - timedelta(minutes=2)))
                    .limit(1).execute().data
                )
                if not recent:
                    code = issue("staff", rows[0]["id"], 1)
                    send_email(
                        email,
                        "Your school password reset code",
                        "<p>Your password reset code is <b>" + escape(code) + "</b>.</p>"
                        "<p>It works once and expires in 1 hour. If you didn't ask for it, ignore this email.</p>",
                    )
        except Exception:
            app.logger.exception("school forgot failed")
        return generic

    @app.post("/school/api/reset")
    @limiter.limit("10 per hour")
    def school_reset():
        data = request.get_json(silent=True) or {}
        email = str(data.get("email", "")).strip().lower()[:254]
        password = str(data.get("password", ""))
        if not strong_password(password):
            return jsonify(error=WEAK), 400
        bad = jsonify(error=FAIL), 403
        try:
            rows = (
                supabase.table("school_staff").select("id")
                .eq("email", email).eq("status", "active").limit(1).execute().data
            )
            if not rows or not redeem("staff", rows[0]["id"], data.get("code")):
                return bad
            supabase.table("school_staff").update(
                {"password_hash": hash_pw(password), "must_change": False}
            ).eq("id", rows[0]["id"]).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("school reset failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- parents: staff issue a code, the parent resets ----------
    @app.post("/school/api/admin/students/<int:sid>/parents/<int:pid>/reset")
    @limiter.limit("30 per minute")
    @office_required
    def parent_reset_code(sid, pid):
        try:
            link = (
                supabase.table("school_parent_children").select("parent_id")
                .eq("parent_id", pid).eq("student_id", sid).limit(1).execute().data
            )
            if not link:
                return jsonify(error="Not found"), 404
            return jsonify(code=issue("parent", pid, 24), hours=24), 201
        except Exception:
            app.logger.exception("parent reset code failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/parent/reset")
    @limiter.limit("10 per hour")
    def parent_reset():
        data = request.get_json(silent=True) or {}
        phone = norm_phone(data.get("phone"))
        password = str(data.get("password", ""))
        if not re.fullmatch(r"[0-9]{11,15}", phone):
            return jsonify(error="Enter the phone number on your account."), 400
        if not strong_password(password):
            return jsonify(error=WEAK), 400
        bad = jsonify(error=FAIL), 403
        try:
            rows = (
                supabase.table("school_parents").select("id")
                .eq("phone", phone).limit(1).execute().data
            )
            if not rows or not redeem("parent", rows[0]["id"], data.get("code")):
                return bad
            supabase.table("school_parents").update(
                {"password_hash": hash_pw(password)}
            ).eq("id", rows[0]["id"]).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("parent reset failed")
            return jsonify(error="Service unavailable"), 503
