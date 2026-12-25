import re
from datetime import date

from flask import jsonify, request


def register_student_tools(app, supabase, limiter, office_required, parse_day):

    @app.get("/school/api/admin/movable")
    @limiter.limit("60 per minute")
    @office_required
    def students_movable():
        c = request.args.get("c", "")
        q = supabase.table("school_students").select(
            "id,admission_no,full_name,status,left_on,left_reason"
        )
        if c == "left":
            q = q.eq("status", "left")
        elif c == "none":
            q = q.eq("status", "active").is_("class_id", "null")
        elif re.fullmatch(r"[0-9]{1,18}", c):
            q = q.eq("status", "active").eq("class_id", int(c))
        else:
            return jsonify(error="Choose a class."), 400
        try:
            return jsonify(q.order("full_name").limit(1000).execute().data)
        except Exception:
            app.logger.exception("movable list failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/admin/students/move")
    @limiter.limit("20 per minute")
    @office_required
    def students_move():
        data = request.get_json(silent=True) or {}
        raw = data.get("ids")
        to = str(data.get("to", ""))
        if not isinstance(raw, list) or not raw or len(raw) > 500:
            return jsonify(error="Choose between 1 and 500 students."), 400
        try:
            ids = sorted({int(v) for v in raw})
        except (TypeError, ValueError):
            return jsonify(error="Invalid students."), 400
        try:
            if to == "left":
                day = parse_day(data.get("left_on")) or date.today()
                reason = str(data.get("left_reason") or "").strip()
                if len(reason) > 200:
                    return jsonify(error="The reason can be at most 200 characters."), 400
                changes = {"class_id": None, "status": "left",
                           "left_on": day.isoformat(), "left_reason": reason or None}
            elif re.fullmatch(r"[0-9]{1,18}", to):
                found = (
                    supabase.table("school_classes").select("id")
                    .eq("id", int(to)).limit(1).execute().data
                )
                if not found:
                    return jsonify(error="That class no longer exists."), 404
                changes = {"class_id": int(to), "status": "active",
                           "left_on": None, "left_reason": None}
            else:
                return jsonify(error="Choose where to move them."), 400
            done = supabase.table("school_students").update(changes).in_("id", ids).execute().data
            return jsonify(moved=len(done))
        except Exception:
            app.logger.exception("students move failed")
            return jsonify(error="Service unavailable"), 503
