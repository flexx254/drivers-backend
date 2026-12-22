from collections import Counter
from datetime import date

from flask import jsonify, request


def register_diary(app, supabase, limiter, school_required,
                   class_row, enrolled_students, parse_day, can_access_class):

    NO = (jsonify(error="That class isn't one of yours"), 403)

    def fetch_all(build):
        rows, start = [], 0
        while True:
            chunk = build().range(start, start + 999).execute().data
            rows += chunk
            if len(chunk) < 1000:
                return rows
            start += 1000

    def hw_row(hid):
        r = (
            supabase.table("school_homework").select("*")
            .eq("id", hid).limit(1).execute().data
        )
        return r[0] if r else None

    # ---------- absence log ----------
    @app.get("/school/api/admin/classes/<int:cid>/attendance/absences")
    @limiter.limit("30 per minute")
    @school_required
    def school_absence_log(cid):
        term_id = request.args.get("term", type=int)
        if term_id is None:
            return jsonify(error="Choose a term"), 400
        try:
            if not can_access_class(cid):
                return jsonify(error="That class isn't one of yours"), 403
            t = (
                supabase.table("school_terms").select("start_date,end_date")
                .eq("id", term_id).limit(1).execute().data
            )
            if not t:
                return jsonify(error="Term not found"), 404
            t = t[0]
            names = {s["id"]: s["full_name"] for s in enrolled_students(cid)}
            recs = fetch_all(
                lambda: supabase.table("school_attendance")
                .select("student_id,day,reason,excused")
                .eq("class_id", cid).eq("status", "absent")
                .gte("day", t["start_date"]).lte("day", t["end_date"])
                .order("day", desc=True).order("id")
            )
            return jsonify([
                {
                    "day": r["day"],
                    "student": names.get(r["student_id"], "Former student"),
                    "excused": bool(r["excused"]),
                    "reason": r["reason"] or "",
                }
                for r in recs
            ])
        except Exception:
            app.logger.exception("school absence log failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- homework entries ----------
    @app.get("/school/api/admin/classes/<int:cid>/homework")
    @limiter.limit("60 per minute")
    @school_required
    def school_hw_list(cid):
        try:
            if not can_access_class(cid):
                return jsonify(error="That class isn't one of yours"), 403
            cls = class_row(cid)
            if not cls:
                return jsonify(error="Not found"), 404
            students = enrolled_students(cid)
            ids = {s["id"] for s in students}
            hws = (
                supabase.table("school_homework")
                .select("id,subject,textbook,pages,task,assigned_on,due_on")
                .eq("class_id", cid).order("due_on", desc=True).limit(200)
                .execute().data
            )
            done = Counter()
            if hws:
                hid_list = [h["id"] for h in hws]
                rows = fetch_all(
                    lambda: supabase.table("school_homework_status")
                    .select("homework_id,student_id,done")
                    .in_("homework_id", hid_list).order("id")
                )
                for r in rows:
                    if r["done"] and r["student_id"] in ids:
                        done[r["homework_id"]] += 1
            total = len(students)
            for h in hws:
                d = done[h["id"]]
                h["done"] = d
                h["total"] = total
                h["percent"] = round(d * 100 / total, 1) if total else None
            return jsonify(name=cls["name"], homework=hws)
        except Exception:
            app.logger.exception("school homework list failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/admin/classes/<int:cid>/homework")
    @limiter.limit("30 per minute")
    @school_required
    def school_hw_create(cid):
        data = request.get_json(silent=True) or {}
        subject = str(data.get("subject") or "").strip()
        textbook = str(data.get("textbook") or "").strip()
        pages = str(data.get("pages") or "").strip()
        task = str(data.get("task") or "").strip()
        due = parse_day(data.get("due_on"))
        assigned = parse_day(data.get("assigned_on")) or date.today()
        if not subject or len(subject) > 60:
            return jsonify(error="Enter a subject (up to 60 characters)"), 400
        if len(textbook) > 100 or len(pages) > 50 or len(task) > 500:
            return jsonify(error="One of the fields is too long"), 400
        if not due:
            return jsonify(error="Choose a due date"), 400
        if due < assigned:
            return jsonify(error="The due date can't be before the day it was set"), 400
        try:
            if not can_access_class(cid):
                return jsonify(error="That class isn't one of yours"), 403
            if not class_row(cid):
                return jsonify(error="Class not found"), 404
            supabase.table("school_homework").insert({
                "class_id": cid, "subject": subject,
                "textbook": textbook or None, "pages": pages or None,
                "task": task or None,
                "assigned_on": assigned.isoformat(), "due_on": due.isoformat(),
            }).execute()
            return jsonify(ok=True), 201
        except Exception:
            app.logger.exception("school homework create failed")
            return jsonify(error="Service unavailable"), 503

    @app.delete("/school/api/admin/homework/<int:hid>")
    @limiter.limit("30 per minute")
    @school_required
    def school_hw_delete(hid):
        try:
            h = hw_row(hid)
            if not h:
                return jsonify(error="Not found"), 404
            if not can_access_class(h["class_id"]):
                return jsonify(error="That class isn't one of yours"), 403
            supabase.table("school_homework").delete().eq("id", hid).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("school homework delete failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- who did it ----------
    @app.get("/school/api/admin/homework/<int:hid>")
    @limiter.limit("60 per minute")
    @school_required
    def school_hw_get(hid):
        try:
            h = hw_row(hid)
            if not h:
                return jsonify(error="Not found"), 404
            if not can_access_class(h["class_id"]):
                return jsonify(error="That class isn't one of yours"), 403
            students = enrolled_students(h["class_id"])
            rows = (
                supabase.table("school_homework_status").select("student_id,done")
                .eq("homework_id", hid).execute().data
            )
            st = {r["student_id"]: r["done"] for r in rows}
            return jsonify(
                homework={k: h[k] for k in ("id", "subject", "textbook", "pages", "due_on")},
                students=[dict(s, done=bool(st.get(s["id"]))) for s in students],
            )
        except Exception:
            app.logger.exception("school homework load failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/admin/homework/<int:hid>/status")
    @limiter.limit("30 per minute")
    @school_required
    def school_hw_status(hid):
        marks = (request.get_json(silent=True) or {}).get("marks")
        if not isinstance(marks, dict) or not marks:
            return jsonify(error="Nothing to save"), 400
        try:
            h = hw_row(hid)
            if not h:
                return jsonify(error="Not found"), 404
            if not can_access_class(h["class_id"]):
                return jsonify(error="That class isn't one of yours"), 403
            valid = {s["id"] for s in enrolled_students(h["class_id"])}
            rows = []
            for k, v in marks.items():
                try:
                    sid = int(k)
                except ValueError:
                    return jsonify(error="Invalid student"), 400
                if sid not in valid or not isinstance(v, bool):
                    return jsonify(error="Invalid student or value"), 400
                rows.append({"homework_id": hid, "student_id": sid, "done": v})
            supabase.table("school_homework_status").upsert(
                rows, on_conflict="homework_id,student_id"
            ).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("school homework status failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- percentage per student ----------
    @app.get("/school/api/admin/classes/<int:cid>/homework/summary")
    @limiter.limit("30 per minute")
    @school_required
    def school_hw_summary(cid):
        try:
            if not can_access_class(cid):
                return jsonify(error="That class isn't one of yours"), 403
            students = enrolled_students(cid)
            hws = (
                supabase.table("school_homework").select("id")
                .eq("class_id", cid).limit(500).execute().data
            )
            hid_list = [h["id"] for h in hws]
            done = Counter()
            if hid_list:
                rows = fetch_all(
                    lambda: supabase.table("school_homework_status")
                    .select("student_id,done")
                    .in_("homework_id", hid_list).eq("done", True).order("id")
                )
                for r in rows:
                    done[r["student_id"]] += 1
            total = len(hid_list)
            out = []
            for s in students:
                d = done[s["id"]]
                out.append(dict(
                    s, done=d, total=total,
                    percent=round(d * 100 / total, 1) if total else None,
                ))
            return jsonify(total=total, students=out)
        except Exception:
            app.logger.exception("school homework summary failed")
            return jsonify(error="Service unavailable"), 503
