import re
from collections import Counter
from datetime import datetime, timezone

from flask import g, jsonify, request

from sch_parent_auth import make_parent_tools

LEVELS = {
    "pre_primary": "Pre-Primary (PP1 and PP2)",
    "lower_primary": "Lower Primary (Grades 1 to 3)",
    "upper_primary": "Upper Primary (Grades 4 to 6)",
    "junior": "Junior School (Grades 7 to 9)",
}
POINT_LEVELS = ("EE1", "EE2", "ME1", "ME2", "AE1", "AE2", "BE1", "BE2")
RUBRIC_LEVELS = ("EE", "ME", "AE", "BE")
POINTS = {"EE1": 8, "EE2": 7, "ME1": 6, "ME2": 5, "AE1": 4, "AE2": 3, "BE1": 2, "BE2": 1}
BY_POINTS = {v: k for k, v in POINTS.items()}
COMPETENCIES = [
    "Communication and Collaboration", "Critical Thinking and Problem Solving",
    "Creativity and Imagination", "Citizenship", "Digital Literacy",
    "Learning to Learn", "Self-efficacy",
]
VALUES = ["Love", "Responsibility", "Respect", "Unity", "Peace", "Patriotism", "Integrity"]
ALL_ITEMS = COMPETENCIES + VALUES


def chunks(seq, n=100):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


def now_stamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def level_from_score(s):
    if s >= 90:
        return "EE1"
    if s >= 75:
        return "EE2"
    if s >= 58:
        return "ME1"
    if s >= 41:
        return "ME2"
    if s >= 31:
        return "AE1"
    if s >= 21:
        return "AE2"
    if s >= 11:
        return "BE1"
    return "BE2"


def scale_of(level):
    # Grades 4 to 9 use scores and eight sub-levels. PP1 to Grade 3 use four levels.
    return "points" if level in ("upper_primary", "junior") else "rubric"


def parse_score(v):
    if v in (None, ""):
        return None, True
    try:
        n = int(str(v).strip())
    except ValueError:
        return None, False
    return (n, True) if 0 <= n <= 100 else (None, False)


def register(app, supabase, limiter, ctx):
    school_required = ctx.school_required
    office_required = ctx.office_required
    admin_required = ctx.admin_required
    fetch_all = ctx.fetch_all
    parse_day = ctx.parse_day
    can_access_class = ctx.can_access_class
    parent_required, my_child = make_parent_tools(supabase)

    def is_office():
        return g.staff["role"] in ("admin", "office")

    # ---------- shared helpers ----------
    def term_row(tid):
        r = (
            supabase.table("school_terms").select("id,name,start_date,end_date")
            .eq("id", tid).limit(1).execute().data
        )
        return r[0] if r else None

    def class_info(cid):
        """(class name, CBC level, class teacher name) for a class."""
        if not cid:
            return None, None, None
        rows = (
            supabase.table("school_classes").select("id,name,grade_id,teacher_id")
            .eq("id", cid).limit(1).execute().data
        )
        if not rows:
            return None, None, None
        c = rows[0]
        level = None
        if c["grade_id"]:
            gr = (
                supabase.table("school_grades").select("cbc_level")
                .eq("id", c["grade_id"]).limit(1).execute().data
            )
            level = gr[0]["cbc_level"] if gr else None
        teacher = None
        if c["teacher_id"]:
            t = (
                supabase.table("school_teachers").select("full_name")
                .eq("id", c["teacher_id"]).limit(1).execute().data
            )
            teacher = t[0]["full_name"] if t else None
        return c["name"], level, teacher

    def areas_for(level):
        return (
            supabase.table("school_learning_areas").select("id,name,position")
            .eq("level", level).order("position").order("id").execute().data
        )

    def active_students(cid):
        return (
            supabase.table("school_students").select("id,full_name,admission_no")
            .eq("class_id", cid).eq("status", "active").order("full_name").execute().data
        )

    def published_ids(term_id, ids):
        out = set()
        for part in chunks(ids):
            rows = (
                supabase.table("school_reports").select("student_id")
                .eq("term_id", term_id).eq("published", True)
                .in_("student_id", part).execute().data
            )
            out |= {r["student_id"] for r in rows}
        return out

    def attendance_for(sid, term):
        recs = fetch_all(
            lambda: supabase.table("school_attendance").select("status")
            .eq("student_id", sid)
            .gte("day", term["start_date"]).lte("day", term["end_date"])
            .order("day").order("id")
        )
        st = [r["status"] for r in recs]
        present, late, absent = st.count("present"), st.count("late"), st.count("absent")
        days = len(recs)
        return {"days": days, "present": present, "late": late, "absent": absent,
                "percent": round((present + late) * 100 / days, 1) if days else None}

    def staff_can_see(st):
        if is_office():
            return True
        return bool(st["class_id"]) and can_access_class(st["class_id"])

    def build_card(sid, term_id, for_parent):
        st = (
            supabase.table("school_students").select("id,full_name,admission_no,class_id")
            .eq("id", sid).limit(1).execute().data[0]
        )
        term = term_row(term_id)
        rep = (
            supabase.table("school_reports").select("*")
            .eq("student_id", sid).eq("term_id", term_id).limit(1).execute().data
        )
        rep = rep[0] if rep else None
        if rep and rep["cbc_level"]:
            cname, level, teacher = rep["class_name"], rep["cbc_level"], rep["class_teacher"]
        else:
            cname, level, teacher = class_info(st["class_id"])
        scale = scale_of(level) if level else None
        areas = areas_for(level) if level else []
        assess = {
            a["area_id"]: a for a in supabase.table("school_assessments")
            .select("area_id,score,level,comment")
            .eq("student_id", sid).eq("term_id", term_id).execute().data
        }
        rows, total, n = [], 0, 0
        for a in areas:
            x = assess.get(a["id"])
            if for_parent and not x:
                continue
            row = {"area": a["name"], "score": x["score"] if x else None,
                   "level": x["level"] if x else "", "comment": (x["comment"] or "") if x else ""}
            if x and scale == "points":
                pts = POINTS.get(x["level"])
                row["points"] = pts
                if pts:
                    total += pts
                    n += 1
            rows.append(row)
        summary = None
        if scale == "points" and n:
            mean = total / n
            summary = {"total": total, "possible": 8 * n, "areas": n, "mean": round(mean, 1),
                       "level": BY_POINTS[max(1, min(8, int(mean + 0.5)))]}
        ratings = {
            r["item"]: r["level"] for r in supabase.table("school_report_ratings")
            .select("item,level").eq("student_id", sid).eq("term_id", term_id).execute().data
        }
        return {
            "student": {"full_name": st["full_name"], "admission_no": st["admission_no"]},
            "term": {"id": term["id"], "name": term["name"],
                     "start": term["start_date"], "end": term["end_date"]},
            "class_name": cname or "", "class_teacher": teacher or "",
            "level": level, "level_label": LEVELS.get(level, ""), "scale": scale,
            "areas": rows, "summary": summary,
            "competencies": [{"item": c, "level": ratings.get(c, "")} for c in COMPETENCIES],
            "values": [{"item": v, "level": ratings.get(v, "")} for v in VALUES],
            "attendance": attendance_for(sid, term),
            "teacher_remarks": (rep["teacher_remarks"] or "") if rep else "",
            "head_remarks": (rep["head_remarks"] or "") if rep else "",
            "next_term_opens": (rep["next_term_opens"] or "") if rep else "",
            "published": bool(rep and rep["published"]),
        }

    # ---------- admin: CBC level of each grade, learning areas ----------
    @app.get("/school/api/admin/cbc/setup")
    @limiter.limit("30 per minute")
    @admin_required
    def cbc_setup():
        try:
            grades = (
                supabase.table("school_grades").select("id,name,cbc_level")
                .order("id").execute().data
            )
            areas = (
                supabase.table("school_learning_areas").select("id,level,name,position")
                .order("position").order("id").execute().data
            )
            by = {}
            for a in areas:
                by.setdefault(a["level"], []).append({"id": a["id"], "name": a["name"]})
            return jsonify(grades=grades, areas=by,
                           levels=[{"code": k, "label": v} for k, v in LEVELS.items()])
        except Exception:
            app.logger.exception("cbc setup failed")
            return jsonify(error="Service unavailable"), 503

    @app.put("/school/api/admin/cbc/grades/<int:gid>")
    @limiter.limit("30 per minute")
    @admin_required
    def cbc_set_grade(gid):
        level = (request.get_json(silent=True) or {}).get("cbc_level") or None
        if level is not None and level not in LEVELS:
            return jsonify(error="Choose a valid CBC level."), 400
        try:
            done = supabase.table("school_grades").update({"cbc_level": level}).eq("id", gid).execute().data
            if not done:
                return jsonify(error="Not found"), 404
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("cbc set grade failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/admin/cbc/areas")
    @limiter.limit("30 per minute")
    @admin_required
    def cbc_add_area():
        data = request.get_json(silent=True) or {}
        level = data.get("level")
        name = re.sub(r"\s+", " ", str(data.get("name") or "").strip())
        if level not in LEVELS:
            return jsonify(error="Choose a valid CBC level."), 400
        if not re.fullmatch(r"[\w &/(),.'\-]{2,80}", name):
            return jsonify(error="Enter a learning area name (up to 80 characters)."), 400
        try:
            last = (
                supabase.table("school_learning_areas").select("position")
                .eq("level", level).order("position", desc=True).limit(1).execute().data
            )
            pos = (last[0]["position"] if last else 0) + 1
            supabase.table("school_learning_areas").insert(
                {"level": level, "name": name, "position": pos}
            ).execute()
            return jsonify(ok=True), 201
        except Exception as e:
            if "duplicate" in str(e).lower():
                return jsonify(error="That learning area already exists for this level."), 409
            app.logger.exception("cbc add area failed")
            return jsonify(error="Service unavailable"), 503

    @app.delete("/school/api/admin/cbc/areas/<int:aid>")
    @limiter.limit("30 per minute")
    @admin_required
    def cbc_delete_area(aid):
        try:
            # Marks already entered for this area are removed with it
            supabase.table("school_learning_areas").delete().eq("id", aid).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("cbc delete area failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- staff: class overview ----------
    @app.get("/school/api/admin/reports/class/<int:cid>/overview")
    @limiter.limit("60 per minute")
    @school_required
    def rep_overview(cid):
        term_id = request.args.get("term", type=int)
        if term_id is None:
            return jsonify(error="Choose a term."), 400
        try:
            if not can_access_class(cid):
                return jsonify(error="That class isn't one of yours"), 403
            cname, level, _ = class_info(cid)
            if not cname:
                return jsonify(error="Not found"), 404
            studs = active_students(cid)
            ids = [s["id"] for s in studs]
            areas = areas_for(level) if level else []
            area_ids = {a["id"] for a in areas}
            counts = Counter()
            for part in chunks(ids):
                for a in fetch_all(
                    lambda part=part: supabase.table("school_assessments")
                    .select("student_id,area_id").eq("term_id", term_id)
                    .in_("student_id", part).order("id")
                ):
                    if a["area_id"] in area_ids:
                        counts[a["student_id"]] += 1
            pub = published_ids(term_id, ids)
            return jsonify(
                **{"class": cname}, level=level, level_label=LEVELS.get(level, ""),
                scale=scale_of(level) if level else None,
                areas=[{"id": a["id"], "name": a["name"]} for a in areas],
                total_areas=len(areas), can_publish=is_office(),
                students=[dict(s, marks=counts[s["id"]], published=s["id"] in pub) for s in studs],
            )
        except Exception:
            app.logger.exception("report overview failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- staff: enter one learning area for the whole class ----------
    @app.get("/school/api/admin/reports/class/<int:cid>/marks")
    @limiter.limit("60 per minute")
    @school_required
    def rep_marks_get(cid):
        term_id = request.args.get("term", type=int)
        area_id = request.args.get("area", type=int)
        if term_id is None or area_id is None:
            return jsonify(error="Choose a term and a learning area."), 400
        try:
            if not can_access_class(cid):
                return jsonify(error="That class isn't one of yours"), 403
            cname, level, _ = class_info(cid)
            if not cname:
                return jsonify(error="Not found"), 404
            if not level:
                return jsonify(error="Set the CBC level for this class's grade first (Report card setup)."), 400
            area = (
                supabase.table("school_learning_areas").select("id,name,level")
                .eq("id", area_id).limit(1).execute().data
            )
            if not area or area[0]["level"] != level:
                return jsonify(error="That learning area isn't for this class."), 404
            studs = active_students(cid)
            ids = [s["id"] for s in studs]
            marks = {}
            for part in chunks(ids):
                for a in (
                    supabase.table("school_assessments").select("student_id,score,level,comment")
                    .eq("term_id", term_id).eq("area_id", area_id)
                    .in_("student_id", part).execute().data
                ):
                    marks[a["student_id"]] = a
            locked = published_ids(term_id, ids)
            out = []
            for s in studs:
                m = marks.get(s["id"])
                out.append({
                    "id": s["id"], "full_name": s["full_name"], "admission_no": s["admission_no"],
                    "score": m["score"] if m else None, "level": m["level"] if m else "",
                    "comment": (m["comment"] or "") if m else "",
                    "locked": s["id"] in locked and not is_office(),
                })
            return jsonify(**{"class": cname}, area=area[0]["name"], scale=scale_of(level), students=out)
        except Exception:
            app.logger.exception("report marks load failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/admin/reports/class/<int:cid>/marks")
    @limiter.limit("30 per minute")
    @school_required
    def rep_marks_save(cid):
        data = request.get_json(silent=True) or {}
        try:
            term_id = int(data.get("term_id"))
            area_id = int(data.get("area_id"))
        except (TypeError, ValueError):
            return jsonify(error="Choose a term and a learning area."), 400
        rows_in = data.get("rows")
        if not isinstance(rows_in, list) or not rows_in or len(rows_in) > 200:
            return jsonify(error="Nothing to save."), 400
        try:
            if not can_access_class(cid):
                return jsonify(error="That class isn't one of yours"), 403
            cname, level, _ = class_info(cid)
            if not cname or not level:
                return jsonify(error="Set the CBC level for this class's grade first."), 400
            area = (
                supabase.table("school_learning_areas").select("id,level")
                .eq("id", area_id).limit(1).execute().data
            )
            if not area or area[0]["level"] != level:
                return jsonify(error="That learning area isn't for this class."), 404
            if not term_row(term_id):
                return jsonify(error="Term not found"), 404
            scale = scale_of(level)
            valid = {s["id"] for s in active_students(cid)}
            save, clear = [], []
            for r in rows_in:
                try:
                    sid = int(r.get("student_id"))
                except (TypeError, ValueError, AttributeError):
                    return jsonify(error="Invalid student."), 400
                if sid not in valid:
                    return jsonify(error="One of the students is not in this class."), 400
                score, ok = parse_score(r.get("score"))
                if not ok:
                    return jsonify(error="Scores are whole numbers from 0 to 100."), 400
                lvl = str(r.get("level") or "").strip().upper()
                comment = str(r.get("comment") or "").strip()
                if len(comment) > 120:
                    return jsonify(error="A comment can be at most 120 characters."), 400
                if scale == "points":
                    if score is not None:
                        lvl = level_from_score(score)
                    elif lvl and lvl not in POINT_LEVELS:
                        return jsonify(error="Invalid level."), 400
                else:
                    score = None
                    if lvl and lvl not in RUBRIC_LEVELS:
                        return jsonify(error="Invalid level."), 400
                if not lvl and score is None and not comment:
                    clear.append(sid)
                    continue
                if not lvl:
                    return jsonify(error="Enter a score or choose a level for every row you fill in."), 400
                save.append({"student_id": sid, "term_id": term_id, "area_id": area_id,
                             "score": score, "level": lvl, "comment": comment or None,
                             "recorded_by": g.staff["id"], "updated_at": now_stamp()})
            touched = [r["student_id"] for r in save] + clear
            if not is_office() and published_ids(term_id, touched):
                return jsonify(error="A published report can't be changed by a teacher. Ask the office to unpublish it."), 403
            for part in chunks(save):
                supabase.table("school_assessments").upsert(
                    part, on_conflict="student_id,term_id,area_id"
                ).execute()
            for part in chunks(clear):
                supabase.table("school_assessments").delete() \
                    .eq("term_id", term_id).eq("area_id", area_id).in_("student_id", part).execute()
            return jsonify(saved=len(save), cleared=len(clear))
        except Exception:
            app.logger.exception("report marks save failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- staff: one student's report card ----------
    @app.get("/school/api/admin/reports/student/<int:sid>")
    @limiter.limit("60 per minute")
    @school_required
    def rep_student(sid):
        term_id = request.args.get("term", type=int)
        if term_id is None:
            return jsonify(error="Choose a term."), 400
        try:
            st = (
                supabase.table("school_students").select("id,class_id")
                .eq("id", sid).limit(1).execute().data
            )
            if not st:
                return jsonify(error="Not found"), 404
            if not staff_can_see(st[0]):
                return jsonify(error="That student isn't in one of your classes."), 403
            if not term_row(term_id):
                return jsonify(error="Term not found"), 404
            return jsonify(build_card(sid, term_id, False))
        except Exception:
            app.logger.exception("report student failed")
            return jsonify(error="Service unavailable"), 503

    @app.put("/school/api/admin/reports/student/<int:sid>")
    @limiter.limit("30 per minute")
    @school_required
    def rep_save_student(sid):
        data = request.get_json(silent=True) or {}
        try:
            term_id = int(data.get("term_id"))
        except (TypeError, ValueError):
            return jsonify(error="Choose a term."), 400
        t_remarks = str(data.get("teacher_remarks") or "").strip()
        h_remarks = str(data.get("head_remarks") or "").strip()
        if len(t_remarks) > 500 or len(h_remarks) > 500:
            return jsonify(error="Remarks can be at most 500 characters."), 400
        nto = None
        if str(data.get("next_term_opens") or "").strip():
            d = parse_day(data.get("next_term_opens"))
            if not d:
                return jsonify(error="Enter a valid date for when next term opens."), 400
            nto = d.isoformat()
        ratings = data.get("ratings") or {}
        if not isinstance(ratings, dict):
            return jsonify(error="Invalid ratings."), 400
        for item, lvl in ratings.items():
            if item not in ALL_ITEMS or lvl not in ("", *RUBRIC_LEVELS):
                return jsonify(error="Invalid rating."), 400
        try:
            st = (
                supabase.table("school_students").select("id,class_id")
                .eq("id", sid).limit(1).execute().data
            )
            if not st:
                return jsonify(error="Not found"), 404
            if not staff_can_see(st[0]):
                return jsonify(error="That student isn't in one of your classes."), 403
            if not term_row(term_id):
                return jsonify(error="Term not found"), 404
            existing = (
                supabase.table("school_reports").select("id,cbc_level,published")
                .eq("student_id", sid).eq("term_id", term_id).limit(1).execute().data
            )
            existing = existing[0] if existing else None
            if existing and existing["published"] and not is_office():
                return jsonify(error="A published report can't be changed by a teacher. Ask the office to unpublish it."), 403
            record = {"student_id": sid, "term_id": term_id, "teacher_remarks": t_remarks or None}
            if is_office():
                record["head_remarks"] = h_remarks or None
                record["next_term_opens"] = nto
            # The class, level and class teacher are noted once, so promoting
            # a student later never changes an old term's card.
            if not existing or not existing["cbc_level"]:
                cname, level, teacher = class_info(st[0]["class_id"])
                record.update({"class_name": cname, "cbc_level": level, "class_teacher": teacher})
            supabase.table("school_reports").upsert(record, on_conflict="student_id,term_id").execute()
            keep = [{"student_id": sid, "term_id": term_id, "item": i, "level": l}
                    for i, l in ratings.items() if l]
            drop = [i for i, l in ratings.items() if not l]
            if keep:
                supabase.table("school_report_ratings").upsert(
                    keep, on_conflict="student_id,term_id,item"
                ).execute()
            if drop:
                supabase.table("school_report_ratings").delete() \
                    .eq("student_id", sid).eq("term_id", term_id).in_("item", drop).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("report save failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- office and admin: publish to parents ----------
    @app.post("/school/api/admin/reports/class/<int:cid>/publish")
    @limiter.limit("20 per minute")
    @office_required
    def rep_publish(cid):
        data = request.get_json(silent=True) or {}
        try:
            term_id = int(data.get("term_id"))
        except (TypeError, ValueError):
            return jsonify(error="Choose a term."), 400
        publish = data.get("publish") is True
        try:
            if not term_row(term_id):
                return jsonify(error="Term not found"), 404
            cname, level, teacher = class_info(cid)
            if not cname:
                return jsonify(error="Not found"), 404
            if publish and not level:
                return jsonify(error="Set the CBC level for this class's grade first."), 400
            ids = [s["id"] for s in active_students(cid)]
            have = set()
            for part in chunks(ids):
                have |= {
                    r["student_id"] for r in supabase.table("school_reports").select("student_id")
                    .eq("term_id", term_id).in_("student_id", part).execute().data
                }
            if publish:
                stamp_now = now_stamp()
                new_rows = [
                    {"student_id": i, "term_id": term_id, "class_name": cname, "cbc_level": level,
                     "class_teacher": teacher, "published": True, "published_at": stamp_now}
                    for i in ids if i not in have
                ]
                for part in chunks(new_rows):
                    supabase.table("school_reports").insert(part).execute()
                for part in chunks([i for i in ids if i in have]):
                    supabase.table("school_reports").update(
                        {"published": True, "published_at": stamp_now}
                    ).eq("term_id", term_id).in_("student_id", part).execute()
            else:
                for part in chunks(ids):
                    supabase.table("school_reports").update({"published": False}) \
                        .eq("term_id", term_id).in_("student_id", part).execute()
            return jsonify(students=len(ids), published=publish)
        except Exception:
            app.logger.exception("report publish failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- parents: published report cards of their own child ----------
    @app.get("/school/api/parent/children/<int:sid>/reports")
    @limiter.limit("60 per minute")
    @parent_required
    def parent_reports(sid):
        try:
            if not my_child(sid):
                return jsonify(error="Not found"), 404
            reps = (
                supabase.table("school_reports").select("term_id,class_name")
                .eq("student_id", sid).eq("published", True).execute().data
            )
            terms = {
                t["id"]: t
                for t in supabase.table("school_terms").select("id,name,start_date").execute().data
            }
            out = [
                {"term_id": r["term_id"], "term": terms[r["term_id"]]["name"],
                 "class_name": r["class_name"] or "", "start": terms[r["term_id"]]["start_date"]}
                for r in reps if r["term_id"] in terms
            ]
            out.sort(key=lambda x: x["start"], reverse=True)
            return jsonify(out)
        except Exception:
            app.logger.exception("parent reports failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/parent/children/<int:sid>/reports/<int:tid>")
    @limiter.limit("60 per minute")
    @parent_required
    def parent_report(sid, tid):
        try:
            if not my_child(sid):
                return jsonify(error="Not found"), 404
            rep = (
                supabase.table("school_reports").select("published")
                .eq("student_id", sid).eq("term_id", tid).limit(1).execute().data
            )
            if not rep or not rep[0]["published"]:
                return jsonify(error="Not found"), 404
            return jsonify(build_card(sid, tid, True))
        except Exception:
            app.logger.exception("parent report failed")
            return jsonify(error="Service unavailable"), 503    
