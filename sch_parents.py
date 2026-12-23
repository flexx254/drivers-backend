import hashlib
import hmac
import re
import secrets
from datetime import date, datetime, timedelta, timezone
from functools import wraps

import bcrypt
from flask import g, jsonify, request
from flask_jwt_extended import create_access_token, get_jwt, verify_jwt_in_request

_DUMMY = bcrypt.hashpw(b"parent-dummy-password", bcrypt.gensalt(rounds=12))
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L
INVITE_DAYS = 14
MAX_ATTEMPTS = 5
BAD_CODE = "That code and phone number don't match. Check them, or ask the school for a new code."

CONTACT_FIELDS = (
    ("Father", "father_name", "father_phone"),
    ("Mother", "mother_name", "mother_phone"),
    ("Guardian", "guardian_name", "guardian_phone"),
)


def norm_phone(p):
    d = re.sub(r"\D", "", str(p or ""))
    if len(d) == 10 and d.startswith("0"):
        d = "254" + d[1:]
    elif len(d) == 9 and d[0] in "17":
        d = "254" + d
    return d


def now_utc():
    return datetime.now(timezone.utc)


def stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def register_parents(app, supabase, limiter, office_required, strong_password, fetch_all):

    pepper = app.config["JWT_SECRET_KEY"].encode()
    STUDENT_COLS = "id,full_name,admission_no,class_id,father_name,father_phone,mother_name,mother_phone,guardian_name,guardian_phone"

    def code_hash(code):
        clean = re.sub(r"[^A-Z0-9]", "", str(code or "").upper())
        return hmac.new(pepper, clean.encode(), hashlib.sha256).hexdigest(), len(clean)

    def contacts_of(st):
        out = []
        for rel, n, p in CONTACT_FIELDS:
            if st.get(n) and st.get(p):
                out.append({"relation": rel, "name": st[n], "phone": st[p], "norm": norm_phone(st[p])})
        return out

    def find_match(code, phone_norm):
        """A valid, unused code whose student lists this phone number."""
        h, n = code_hash(code)
        if n != 8:
            return None
        inv = (
            supabase.table("school_invites").select("id,student_id,attempts")
            .eq("code_hash", h).is_("used_at", "null")
            .gt("expires_at", stamp(now_utc())).limit(1).execute().data
        )
        if not inv:
            return None
        inv = inv[0]
        st = (
            supabase.table("school_students").select(STUDENT_COLS)
            .eq("id", inv["student_id"]).limit(1).execute().data
        )
        if not st:
            return None
        hit = next((c for c in contacts_of(st[0]) if c["norm"] == phone_norm), None)
        if not hit:
            attempts = inv["attempts"] + 1
            changes = {"attempts": attempts}
            if attempts >= MAX_ATTEMPTS:
                changes["used_at"] = stamp(now_utc())
            supabase.table("school_invites").update(changes).eq("id", inv["id"]).execute()
            return None
        return {"invite_id": inv["id"], "student_id": st[0]["id"],
                "relation": hit["relation"], "name": hit["name"]}

    def use_invite(invite_id):
        supabase.table("school_invites").update({"used_at": stamp(now_utc())}).eq("id", invite_id).execute()

    # ---------- parent accounts ----------
    @app.post("/school/api/parent/signup")
    @limiter.limit("10 per hour")
    def parent_signup():
        data = request.get_json(silent=True) or {}
        phone = norm_phone(data.get("phone"))
        password = str(data.get("password", ""))
        if not re.fullmatch(r"[0-9]{11,15}", phone):
            return jsonify(error="Enter the phone number the school has for you."), 400
        if not strong_password(password):
            return jsonify(error="Use 10+ characters with upper case, lower case and a number"), 400
        try:
            m = find_match(data.get("code"), phone)
            if not m:
                return jsonify(error=BAD_CODE), 403
            if supabase.table("school_parents").select("id").eq("phone", phone).limit(1).execute().data:
                return jsonify(error="This phone number already has an account. Sign in, then choose Add another child."), 409
            h = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
            pid = (
                supabase.table("school_parents")
                .insert({"phone": phone, "display_name": m["name"], "password_hash": h})
                .execute().data[0]["id"]
            )
            supabase.table("school_parent_children").insert(
                {"parent_id": pid, "student_id": m["student_id"], "relation": m["relation"]}
            ).execute()
            use_invite(m["invite_id"])
            return jsonify(ok=True), 201
        except Exception:
            app.logger.exception("parent signup failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/parent/login")
    @limiter.limit("5 per minute")
    def parent_login():
        data = request.get_json(silent=True) or {}
        phone = norm_phone(data.get("phone"))
        password = str(data.get("password", ""))
        bad = jsonify(error="Invalid phone number or password"), 401
        if not re.fullmatch(r"[0-9]{11,15}", phone) or not password or len(password.encode()) > 72:
            return bad
        try:
            rows = (
                supabase.table("school_parents").select("id,password_hash")
                .eq("phone", phone).limit(1).execute().data
            )
        except Exception:
            app.logger.exception("parent login lookup failed")
            return jsonify(error="Service unavailable"), 503
        p = rows[0] if rows else None
        stored = p["password_hash"].encode() if p else _DUMMY
        try:
            ok = bcrypt.checkpw(password.encode(), stored)
        except ValueError:
            ok = False
        if not (p and ok):
            return bad
        token = create_access_token(
            identity="parent:" + str(p["id"]),
            additional_claims={"scope": "parent"},
            expires_delta=timedelta(hours=2),
        )
        return jsonify(token=token)

    # Every parent request re-reads the account, and only parent tokens pass.
    def parent_required(f):
        @wraps(f)
        def wrapper(*a, **k):
            verify_jwt_in_request()
            claims = get_jwt()
            if claims.get("scope") != "parent":
                return jsonify(error="Forbidden"), 403
            try:
                pid = int(str(claims.get("sub", "")).split(":", 1)[1])
                rows = (
                    supabase.table("school_parents").select("id,phone,display_name")
                    .eq("id", pid).limit(1).execute().data
                )
            except Exception:
                return jsonify(error="Forbidden"), 403
            if not rows:
                return jsonify(error="Forbidden"), 403
            g.parent = rows[0]
            return f(*a, **k)
        return wrapper

    # Only a child linked to this parent's account can ever be read.
    def my_child(sid):
        link = (
            supabase.table("school_parent_children").select("student_id")
            .eq("parent_id", g.parent["id"]).eq("student_id", sid).limit(1).execute().data
        )
        if not link:
            return None
        st = (
            supabase.table("school_students").select("id,full_name,admission_no,class_id")
            .eq("id", sid).limit(1).execute().data
        )
        return st[0] if st else None

    @app.post("/school/api/parent/link")
    @limiter.limit("10 per hour")
    @parent_required
    def parent_link():
        code = (request.get_json(silent=True) or {}).get("code")
        try:
            m = find_match(code, g.parent["phone"])
            if not m:
                return jsonify(error="That code isn't valid for your phone number. Ask the school for a new one."), 403
            exists = (
                supabase.table("school_parent_children").select("student_id")
                .eq("parent_id", g.parent["id"]).eq("student_id", m["student_id"])
                .limit(1).execute().data
            )
            if exists:
                return jsonify(error="That child is already on your account."), 409
            supabase.table("school_parent_children").insert(
                {"parent_id": g.parent["id"], "student_id": m["student_id"], "relation": m["relation"]}
            ).execute()
            use_invite(m["invite_id"])
            return jsonify(ok=True), 201
        except Exception:
            app.logger.exception("parent link failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- what a parent can read ----------
    @app.get("/school/api/parent/children")
    @limiter.limit("60 per minute")
    @parent_required
    def parent_children():
        try:
            links = (
                supabase.table("school_parent_children").select("student_id,relation")
                .eq("parent_id", g.parent["id"]).execute().data
            )
            if not links:
                return jsonify(name=g.parent["display_name"], children=[])
            rel = {l["student_id"]: l["relation"] for l in links}
            studs = (
                supabase.table("school_students").select("id,full_name,admission_no,class_id")
                .in_("id", list(rel)).order("full_name").execute().data
            )
            cids = sorted({s["class_id"] for s in studs if s["class_id"]})
            names = {}
            if cids:
                names = {
                    c["id"]: c["name"]
                    for c in supabase.table("school_classes").select("id,name").in_("id", cids).execute().data
                }
            return jsonify(name=g.parent["display_name"], children=[
                {"id": s["id"], "full_name": s["full_name"], "admission_no": s["admission_no"],
                 "class_name": names.get(s["class_id"]), "relation": rel[s["id"]]}
                for s in studs
            ])
        except Exception:
            app.logger.exception("parent children failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/parent/children/<int:sid>/profile")
    @limiter.limit("60 per minute")
    @parent_required
    def parent_profile(sid):
        try:
            st = my_child(sid)
            if not st:
                return jsonify(error="Not found"), 404
            out = {
                "child": {"full_name": st["full_name"], "admission_no": st["admission_no"]},
                "class": None, "class_teacher": None, "teachers": [],
            }
            if st["class_id"]:
                rows = (
                    supabase.table("school_classes")
                    .select("id,name,grade_id,teacher_id,room,schedule")
                    .eq("id", st["class_id"]).limit(1).execute().data
                )
                if rows:
                    c = rows[0]
                    grade = None
                    if c["grade_id"]:
                        gr = (
                            supabase.table("school_grades").select("name")
                            .eq("id", c["grade_id"]).limit(1).execute().data
                        )
                        grade = gr[0]["name"] if gr else None
                    out["class"] = {"name": c["name"], "grade": grade,
                                    "room": c["room"], "schedule": c["schedule"]}
                    if c["teacher_id"]:
                        t = (
                            supabase.table("school_teachers").select("full_name,phone")
                            .eq("id", c["teacher_id"]).limit(1).execute().data
                        )
                        if t:
                            out["class_teacher"] = {"name": t[0]["full_name"], "phone": t[0]["phone"]}
                    asg = (
                        supabase.table("school_teaching").select("teacher_id,subject_id")
                        .eq("class_id", c["id"]).execute().data
                    )
                    if c["grade_id"]:
                        asg += (
                            supabase.table("school_teaching").select("teacher_id,subject_id")
                            .eq("grade_id", c["grade_id"]).is_("class_id", "null").execute().data
                        )
                    tids = sorted({a["teacher_id"] for a in asg})
                    if tids:
                        tn = {
                            t["id"]: t["full_name"]
                            for t in supabase.table("school_teachers").select("id,full_name")
                            .in_("id", tids).execute().data
                        }
                        sn = {
                            s["id"]: s["name"]
                            for s in supabase.table("school_subjects").select("id,name").execute().data
                        }
                        grouped = {}
                        for a in asg:
                            label = sn.get(a["subject_id"], "Subject") if a["subject_id"] else "All subjects"
                            lst = grouped.setdefault(a["teacher_id"], [])
                            if label not in lst:
                                lst.append(label)
                        out["teachers"] = sorted(
                            ({"name": tn[t], "subjects": s} for t, s in grouped.items() if t in tn),
                            key=lambda x: x["name"],
                        )
            return jsonify(out)
        except Exception:
            app.logger.exception("parent profile failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/parent/children/<int:sid>/homework")
    @limiter.limit("60 per minute")
    @parent_required
    def parent_homework(sid):
        try:
            st = my_child(sid)
            if not st:
                return jsonify(error="Not found"), 404
            if not st["class_id"]:
                return jsonify(homework=[], total=0, done=0, percent=None)
            hws = (
                supabase.table("school_homework")
                .select("id,subject,textbook,pages,task,assigned_on,due_on")
                .eq("class_id", st["class_id"]).order("due_on", desc=True).limit(200)
                .execute().data
            )
            done_ids = set()
            if hws:
                rows = (
                    supabase.table("school_homework_status").select("homework_id")
                    .eq("student_id", sid).eq("done", True)
                    .in_("homework_id", [h["id"] for h in hws]).execute().data
                )
                done_ids = {r["homework_id"] for r in rows}
            for h in hws:
                h["done"] = h["id"] in done_ids
                del h["id"]
            total = len(hws)
            done = len(done_ids)
            return jsonify(homework=hws, total=total, done=done,
                           percent=round(done * 100 / total, 1) if total else None)
        except Exception:
            app.logger.exception("parent homework failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/parent/terms")
    @limiter.limit("60 per minute")
    @parent_required
    def parent_terms():
        try:
            rows = (
                supabase.table("school_terms").select("id,name,start_date,end_date")
                .order("start_date", desc=True).execute().data
            )
            today = date.today().isoformat()
            cur = next((t for t in rows if t["start_date"] <= today <= t["end_date"]),
                       rows[0] if rows else None)
            return jsonify(terms=rows, current=cur["id"] if cur else None)
        except Exception:
            app.logger.exception("parent terms failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/parent/children/<int:sid>/attendance")
    @limiter.limit("60 per minute")
    @parent_required
    def parent_attendance(sid):
        term_id = request.args.get("term", type=int)
        if term_id is None:
            return jsonify(error="Choose a term"), 400
        try:
            st = my_child(sid)
            if not st:
                return jsonify(error="Not found"), 404
            t = (
                supabase.table("school_terms").select("name,start_date,end_date")
                .eq("id", term_id).limit(1).execute().data
            )
            if not t:
                return jsonify(error="Term not found"), 404
            t = t[0]
            recs = fetch_all(
                lambda: supabase.table("school_attendance")
                .select("day,status,reason,excused")
                .eq("student_id", sid)
                .gte("day", t["start_date"]).lte("day", t["end_date"])
                .order("day", desc=True).order("id")
            )
            statuses = [r["status"] for r in recs]
            present = statuses.count("present")
            late = statuses.count("late")
            absent = statuses.count("absent")
            excused = sum(1 for r in recs if r["status"] == "absent" and r["excused"])
            days = len(recs)
            return jsonify(
                term={"name": t["name"], "start": t["start_date"], "end": t["end_date"]},
                days=days, present=present, late=late, absent=absent, excused=excused,
                percent=round((present + late) * 100 / days, 1) if days else None,
                absences=[
                    {"day": r["day"], "excused": bool(r["excused"]), "reason": r["reason"] or ""}
                    for r in recs if r["status"] == "absent"
                ],
            )
        except Exception:
            app.logger.exception("parent attendance failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- staff: registration codes and linked parents ----------
    @app.post("/school/api/admin/students/<int:sid>/invite")
    @limiter.limit("30 per minute")
    @office_required
    def student_invite(sid):
        try:
            st = (
                supabase.table("school_students").select(STUDENT_COLS)
                .eq("id", sid).limit(1).execute().data
            )
            if not st:
                return jsonify(error="Not found"), 404
            if not contacts_of(st[0]):
                return jsonify(error="Add a parent or guardian name and phone number to this student first."), 400
            now = now_utc()
            # any older unused code stops working
            supabase.table("school_invites").update({"used_at": stamp(now)}) \
                .eq("student_id", sid).is_("used_at", "null").execute()
            code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(8))
            h, _ = code_hash(code)
            expires = now + timedelta(days=INVITE_DAYS)
            supabase.table("school_invites").insert(
                {"student_id": sid, "code_hash": h, "expires_at": stamp(expires)}
            ).execute()
            return jsonify(code=code[:4] + "-" + code[4:], expires=expires.date().isoformat(),
                           student=st[0]["full_name"]), 201
        except Exception:
            app.logger.exception("student invite failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/admin/students/<int:sid>/parents")
    @limiter.limit("30 per minute")
    @office_required
    def student_parents(sid):
        try:
            st = (
                supabase.table("school_students").select(STUDENT_COLS)
                .eq("id", sid).limit(1).execute().data
            )
            if not st:
                return jsonify(error="Not found"), 404
            links = (
                supabase.table("school_parent_children").select("parent_id,relation")
                .eq("student_id", sid).execute().data
            )
            parents = []
            if links:
                rel = {l["parent_id"]: l["relation"] for l in links}
                for p in (
                    supabase.table("school_parents").select("id,phone,display_name")
                    .in_("id", list(rel)).execute().data
                ):
                    parents.append({"id": p["id"], "name": p["display_name"],
                                    "phone": p["phone"], "relation": rel[p["id"]]})
            return jsonify(
                student={"full_name": st[0]["full_name"], "admission_no": st[0]["admission_no"]},
                contacts=[{"relation": c["relation"], "name": c["name"], "phone": c["phone"]}
                          for c in contacts_of(st[0])],
                parents=parents,
            )
        except Exception:
            app.logger.exception("student parents failed")
            return jsonify(error="Service unavailable"), 503

    @app.delete("/school/api/admin/students/<int:sid>/parents/<int:pid>")
    @limiter.limit("30 per minute")
    @office_required
    def student_parent_remove(sid, pid):
        try:
            supabase.table("school_parent_children").delete() \
                .eq("parent_id", pid).eq("student_id", sid).execute()
            left = (
                supabase.table("school_parent_children").select("student_id")
                .eq("parent_id", pid).limit(1).execute().data
            )
            if not left:
                supabase.table("school_parents").delete().eq("id", pid).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("student parent remove failed")
            return jsonify(error="Service unavailable"), 503
