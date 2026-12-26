import re
from collections import Counter
from datetime import date, timedelta

from flask import g, jsonify, request

from sch_parent_auth import make_parent_tools

MAX_AMOUNT = 10000000
METHODS = ("Cash", "M-Pesa", "Bank", "Cheque", "Other")


def money(v):
    """Whole shillings only, between 1 and 10,000,000."""
    s = str(v if v is not None else "").strip().replace(",", "")
    if not re.fullmatch(r"[0-9]{1,8}", s):
        return None
    n = int(s)
    return n if 0 < n <= MAX_AMOUNT else None


def clean_category(v):
    c = re.sub(r"\s+", " ", str(v or "").strip())
    return c if re.fullmatch(r"[\w &/(),.'\-]{1,40}", c) else None


def receipt_no(pid):
    return "R-" + str(pid).zfill(6)


def chunks(seq, n=100):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


def kes(n):
    return "KSh " + format(n, ",")


def register(app, supabase, limiter, ctx):
    # Fees are admin only. To let office staff handle fees too, change the
    # next line to: admin_required = ctx.office_required
    admin_required = ctx.admin_required
    fetch_all = ctx.fetch_all
    parse_day = ctx.parse_day
    parent_required, my_child = make_parent_tools(supabase)

    def term_row(tid):
        r = (
            supabase.table("school_terms").select("id,name,start_date,end_date")
            .eq("id", tid).limit(1).execute().data
        )
        return r[0] if r else None

    def item_paid(iid):
        rows = (
            supabase.table("school_fee_payments").select("amount")
            .eq("item_id", iid).is_("voided_at", "null").execute().data
        )
        return sum(r["amount"] for r in rows)

    def ledger(sid, term):
        items = fetch_all(
            lambda: supabase.table("school_fee_items")
            .select("id,term_id,category,amount").eq("student_id", sid).order("id")
        )
        pays = fetch_all(
            lambda: supabase.table("school_fee_payments")
            .select("id,item_id,amount,paid_on,method,reference,voided_at,void_reason")
            .eq("student_id", sid).order("id")
        )
        paid_by = Counter()
        for p in pays:
            if not p["voided_at"]:
                paid_by[p["item_id"]] += p["amount"]
        starts = {
            t["id"]: t["start_date"]
            for t in supabase.table("school_terms").select("id,start_date").execute().data
        }
        cur, prev_total, prev_paid = [], 0, 0
        for i in items:
            if i["term_id"] == term["id"]:
                paid = paid_by[i["id"]]
                cur.append({"id": i["id"], "category": i["category"], "amount": i["amount"],
                            "paid": paid, "balance": i["amount"] - paid})
            elif starts.get(i["term_id"], "9999-12-31") < term["start_date"]:
                prev_total += i["amount"]
                prev_paid += paid_by[i["id"]]
        cur.sort(key=lambda x: x["category"].lower())
        names = {i["id"]: i["category"] for i in cur}
        payments = sorted(
            (
                {"id": p["id"], "receipt": receipt_no(p["id"]), "category": names[p["item_id"]],
                 "amount": p["amount"], "paid_on": p["paid_on"], "method": p["method"] or "",
                 "reference": p["reference"] or "", "voided": bool(p["voided_at"]),
                 "void_reason": p["void_reason"] or ""}
                for p in pays if p["item_id"] in names
            ),
            key=lambda x: (x["paid_on"], x["id"]), reverse=True,
        )
        total = sum(i["amount"] for i in cur)
        paid = sum(i["paid"] for i in cur)
        previous = prev_total - prev_paid
        return {"items": cur, "payments": payments, "total": total, "paid": paid,
                "balance": total - paid, "previous_balance": previous,
                "due": total - paid + previous}

    # ---------- admin: class statement for one term ----------
    @app.get("/school/api/admin/fees/summary")
    @limiter.limit("30 per minute")
    @admin_required
    def fees_summary():
        term_id = request.args.get("term", type=int)
        cid = request.args.get("class", type=int)
        if term_id is None or cid is None:
            return jsonify(error="Choose a term and a class."), 400
        try:
            term = term_row(term_id)
            if not term:
                return jsonify(error="Term not found"), 404
            studs = (
                supabase.table("school_students").select("id,full_name,admission_no")
                .eq("class_id", cid).eq("status", "active").order("full_name").execute().data
            )
            ids = [s["id"] for s in studs]
            items, pays = [], []
            for part in chunks(ids):
                items += fetch_all(
                    lambda part=part: supabase.table("school_fee_items")
                    .select("id,student_id,term_id,amount").in_("student_id", part).order("id")
                )
                pays += fetch_all(
                    lambda part=part: supabase.table("school_fee_payments")
                    .select("item_id,amount").in_("student_id", part)
                    .is_("voided_at", "null").order("id")
                )
            paid_by = Counter()
            for p in pays:
                paid_by[p["item_id"]] += p["amount"]
            starts = {
                t["id"]: t["start_date"]
                for t in supabase.table("school_terms").select("id,start_date").execute().data
            }
            per = {s["id"]: {"total": 0, "paid": 0, "previous": 0} for s in studs}
            for i in items:
                row = per[i["student_id"]]
                if i["term_id"] == term_id:
                    row["total"] += i["amount"]
                    row["paid"] += paid_by[i["id"]]
                elif starts.get(i["term_id"], "9999-12-31") < term["start_date"]:
                    row["previous"] += i["amount"] - paid_by[i["id"]]
            out, totals = [], Counter()
            for s in studs:
                r = per[s["id"]]
                bal = r["total"] - r["paid"]
                row = dict(s, total=r["total"], paid=r["paid"], balance=bal,
                           previous=r["previous"], due=bal + r["previous"])
                out.append(row)
                for k in ("total", "paid", "balance", "previous", "due"):
                    totals[k] += row[k]
            return jsonify(students=out, totals=dict(totals))
        except Exception:
            app.logger.exception("fees summary failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/admin/fees/categories")
    @limiter.limit("30 per minute")
    @admin_required
    def fees_categories():
        try:
            rows = fetch_all(lambda: supabase.table("school_fee_items").select("category").order("id"))
            seen = {}
            for r in rows:
                seen.setdefault(r["category"].lower(), r["category"])
            return jsonify(sorted(seen.values(), key=str.lower))
        except Exception:
            app.logger.exception("fees categories failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- admin: charge a fee to a class or a grade ----------
    @app.post("/school/api/admin/fees/charge")
    @limiter.limit("20 per minute")
    @admin_required
    def fees_charge():
        data = request.get_json(silent=True) or {}
        try:
            term_id = int(data.get("term_id"))
        except (TypeError, ValueError):
            return jsonify(error="Choose a term."), 400
        category = clean_category(data.get("category"))
        amount = money(data.get("amount"))
        if not category:
            return jsonify(error="Enter a fee name (letters and numbers, up to 40 characters)."), 400
        if not amount:
            return jsonify(error="Enter a whole amount in shillings, up to 10,000,000."), 400
        try:
            class_id = int(data["class_id"]) if data.get("class_id") not in (None, "") else None
            grade_id = int(data["grade_id"]) if data.get("grade_id") not in (None, "") else None
        except (TypeError, ValueError):
            return jsonify(error="Choose who to charge."), 400
        if not class_id and not grade_id:
            return jsonify(error="Choose who to charge."), 400
        try:
            if not term_row(term_id):
                return jsonify(error="Term not found"), 404
            if class_id:
                class_ids = [class_id]
            else:
                class_ids = [
                    c["id"] for c in supabase.table("school_classes").select("id")
                    .eq("grade_id", grade_id).execute().data
                ]
            studs = []
            if class_ids:
                studs = (
                    supabase.table("school_students").select("id")
                    .eq("status", "active").in_("class_id", class_ids).execute().data
                )
            ids = [s["id"] for s in studs]
            have = set()
            for part in chunks(ids):
                for r in fetch_all(
                    lambda part=part: supabase.table("school_fee_items")
                    .select("student_id,category").eq("term_id", term_id)
                    .in_("student_id", part).order("id")
                ):
                    if r["category"].lower() == category.lower():
                        have.add(r["student_id"])
            rows = [
                {"student_id": i, "term_id": term_id, "category": category, "amount": amount}
                for i in ids if i not in have
            ]
            for part in chunks(rows):
                supabase.table("school_fee_items").insert(part).execute()
            return jsonify(created=len(rows), skipped=len(ids) - len(rows))
        except Exception:
            app.logger.exception("fees charge failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- admin: one student's statement ----------
    @app.get("/school/api/admin/fees/students/<int:sid>")
    @limiter.limit("60 per minute")
    @admin_required
    def fees_student(sid):
        term_id = request.args.get("term", type=int)
        if term_id is None:
            return jsonify(error="Choose a term."), 400
        try:
            term = term_row(term_id)
            if not term:
                return jsonify(error="Term not found"), 404
            st = (
                supabase.table("school_students").select("id,full_name,admission_no,class_id,status")
                .eq("id", sid).limit(1).execute().data
            )
            if not st:
                return jsonify(error="Not found"), 404
            st = st[0]
            cname = ""
            if st["class_id"]:
                c = (
                    supabase.table("school_classes").select("name")
                    .eq("id", st["class_id"]).limit(1).execute().data
                )
                cname = c[0]["name"] if c else ""
            return jsonify(
                student={"full_name": st["full_name"], "admission_no": st["admission_no"],
                         "class_name": cname, "left": st["status"] == "left"},
                term=term, **ledger(sid, term),
            )
        except Exception:
            app.logger.exception("fees student failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/admin/fees/students/<int:sid>/items")
    @limiter.limit("30 per minute")
    @admin_required
    def fees_add_item(sid):
        data = request.get_json(silent=True) or {}
        try:
            term_id = int(data.get("term_id"))
        except (TypeError, ValueError):
            return jsonify(error="Choose a term."), 400
        category = clean_category(data.get("category"))
        amount = money(data.get("amount"))
        if not category:
            return jsonify(error="Enter a fee name (letters and numbers, up to 40 characters)."), 400
        if not amount:
            return jsonify(error="Enter a whole amount in shillings, up to 10,000,000."), 400
        try:
            if not term_row(term_id):
                return jsonify(error="Term not found"), 404
            if not supabase.table("school_students").select("id").eq("id", sid).limit(1).execute().data:
                return jsonify(error="Not found"), 404
            supabase.table("school_fee_items").insert(
                {"student_id": sid, "term_id": term_id, "category": category, "amount": amount}
            ).execute()
            return jsonify(ok=True), 201
        except Exception as e:
            if "duplicate" in str(e).lower():
                return jsonify(error="That fee is already on this statement for this term."), 409
            app.logger.exception("fees add item failed")
            return jsonify(error="Service unavailable"), 503

    @app.put("/school/api/admin/fees/items/<int:iid>")
    @limiter.limit("30 per minute")
    @admin_required
    def fees_edit_item(iid):
        amount = money((request.get_json(silent=True) or {}).get("amount"))
        if not amount:
            return jsonify(error="Enter a whole amount in shillings, up to 10,000,000."), 400
        try:
            if not supabase.table("school_fee_items").select("id").eq("id", iid).limit(1).execute().data:
                return jsonify(error="Not found"), 404
            paid = item_paid(iid)
            if amount < paid:
                return jsonify(error="That is less than the " + kes(paid) + " already paid."), 400
            supabase.table("school_fee_items").update({"amount": amount}).eq("id", iid).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("fees edit item failed")
            return jsonify(error="Service unavailable"), 503

    @app.delete("/school/api/admin/fees/items/<int:iid>")
    @limiter.limit("30 per minute")
    @admin_required
    def fees_delete_item(iid):
        try:
            if item_paid(iid) > 0:
                return jsonify(error="This fee has payments. Void them first if they were a mistake."), 400
            supabase.table("school_fee_items").delete().eq("id", iid).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("fees delete item failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- admin: payments ----------
    @app.post("/school/api/admin/fees/items/<int:iid>/payments")
    @limiter.limit("30 per minute")
    @admin_required
    def fees_pay(iid):
        data = request.get_json(silent=True) or {}
        amount = money(data.get("amount"))
        if not amount:
            return jsonify(error="Enter a whole amount in shillings."), 400
        day = parse_day(data.get("paid_on")) or date.today()
        if day > date.today() + timedelta(days=1):
            return jsonify(error="The payment date can't be in the future."), 400
        method = data.get("method") if data.get("method") in METHODS else "Other"
        reference = str(data.get("reference") or "").strip()[:40]
        try:
            item = (
                supabase.table("school_fee_items").select("id,student_id,amount")
                .eq("id", iid).limit(1).execute().data
            )
            if not item:
                return jsonify(error="Not found"), 404
            balance = item[0]["amount"] - item_paid(iid)
            if amount > balance:
                return jsonify(error="That is more than the balance (" + kes(balance) + ")."), 400
            row = supabase.table("school_fee_payments").insert({
                "item_id": iid, "student_id": item[0]["student_id"], "amount": amount,
                "paid_on": day.isoformat(), "method": method, "reference": reference or None,
                "recorded_by": g.staff["id"],
            }).execute().data[0]
            return jsonify(receipt=receipt_no(row["id"])), 201
        except Exception:
            app.logger.exception("fees pay failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/admin/fees/payments/<int:pid>/void")
    @limiter.limit("30 per minute")
    @admin_required
    def fees_void(pid):
        reason = str((request.get_json(silent=True) or {}).get("reason") or "").strip()
        if not reason or len(reason) > 200:
            return jsonify(error="Give a reason (up to 200 characters)."), 400
        try:
            p = (
                supabase.table("school_fee_payments").select("id,voided_at")
                .eq("id", pid).limit(1).execute().data
            )
            if not p:
                return jsonify(error="Not found"), 404
            if p[0]["voided_at"]:
                return jsonify(error="That payment is already voided."), 409
            supabase.table("school_fee_payments").update(
                {"voided_at": "now()", "void_reason": reason}
            ).eq("id", pid).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("fees void failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- parents: their own child's fees ----------
    @app.get("/school/api/parent/children/<int:sid>/fees")
    @limiter.limit("60 per minute")
    @parent_required
    def parent_fees(sid):
        term_id = request.args.get("term", type=int)
        if term_id is None:
            return jsonify(error="Choose a term."), 400
        try:
            st = my_child(sid)
            if not st:
                return jsonify(error="Not found"), 404
            term = term_row(term_id)
            if not term:
                return jsonify(error="Term not found"), 404
            led = ledger(sid, term)
            led["items"] = [
                {k: i[k] for k in ("category", "amount", "paid", "balance")} for i in led["items"]
            ]
            led["payments"] = [
                {k: p[k] for k in ("receipt", "category", "amount", "paid_on", "method", "reference")}
                for p in led["payments"] if not p["voided"]
            ]
            return jsonify(term={"name": term["name"]}, **led)
        except Exception:
            app.logger.exception("parent fees failed")
            return jsonify(error="Service unavailable"), 503
