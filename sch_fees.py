import os
import re
from collections import Counter
from datetime import date, timedelta

from flask import Response, g, jsonify, request

from sch_parent_auth import make_parent_tools

MAX_AMOUNT = 10000000
METHODS = ("Cash", "M-Pesa", "Bank", "Cheque", "Other")
KINDS = ("compulsory", "optional")
STRUCT_COLS = "id,term_id,grade_id,category,amount,kind"

_ONES = ("zero one two three four five six seven eight nine ten eleven twelve thirteen "
         "fourteen fifteen sixteen seventeen eighteen nineteen").split()
_TENS = "zero ten twenty thirty forty fifty sixty seventy eighty ninety".split()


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


def words(n):
    if n < 20:
        return _ONES[n]
    if n < 100:
        return _TENS[n // 10] + ("-" + _ONES[n % 10] if n % 10 else "")
    if n < 1000:
        return _ONES[n // 100] + " hundred" + (" and " + words(n % 100) if n % 100 else "")
    for size, name in ((1000000, "million"), (1000, "thousand")):
        if n >= size:
            rest = n % size
            tail = ""
            if rest:
                tail = (" and " if rest < 100 else " ") + words(rest)
            return words(n // size) + " " + name + tail
    return str(n)


def amount_in_words(n):
    return "Kenya shillings " + words(n) + " only"


def applicable(rows, grade_id):
    """The fees that apply to one grade: the general ones plus that grade's
    own. A grade's own entry replaces a general one with the same name."""
    by = {}
    for r in rows:
        if r["grade_id"] is not None and r["grade_id"] != grade_id:
            continue
        key = r["category"].lower()
        cur = by.get(key)
        if cur is None or (r["grade_id"] is not None and cur["grade_id"] is None):
            by[key] = r
    return sorted(by.values(), key=lambda r: r["category"].lower())


def build_pdf(d):
    """An A5 receipt as PDF bytes. Needs the reportlab package."""
    from io import BytesIO

    from reportlab.lib.pagesizes import A5
    from reportlab.lib.units import mm
    from reportlab.lib.utils import simpleSplit
    from reportlab.pdfgen import canvas

    def t(s):  # the built-in PDF fonts cover Latin-1 only
        return str(s).encode("latin-1", "replace").decode("latin-1")

    buf = BytesIO()
    c = canvas.Canvas(buf, pagesize=A5)
    w, h = A5
    left, right = 14 * mm, w - 14 * mm
    label_w = 40 * mm
    y = h - 16 * mm
    c.setTitle("Receipt " + d["receipt"])

    c.setFont("Helvetica-Bold", 15)
    c.drawCentredString(w / 2, y, t(d["school"]))
    y -= 6 * mm
    if d["contact"]:
        c.setFont("Helvetica", 8.5)
        c.drawCentredString(w / 2, y, t(d["contact"]))
        y -= 5 * mm
    c.setFont("Helvetica-Bold", 12)
    c.drawCentredString(w / 2, y, "OFFICIAL RECEIPT")
    y -= 5 * mm
    c.line(left, y, right, y)
    y -= 7 * mm

    rows = [
        ("Receipt no.", d["receipt"]),
        ("Date paid", d["paid_on"]),
        ("Received from", d["paid_by"] or "-"),
        ("Student", d["student"] + " (" + d["admission_no"] + ")"),
        ("Class", d["class_name"] or "-"),
        ("Term", d["term"]),
        ("Paid for", d["category"]),
        ("Amount paid", kes(d["amount"])),
        ("Amount in words", d["words"]),
        ("Method", d["method"] or "-"),
        ("Reference", d["reference"] or "-"),
    ]
    if d["voided"]:
        rows.append(("Status", "VOIDED: " + d["void_reason"]))
    else:
        rows.append(("Balance on this fee", kes(d["fee_balance"])))
        rows.append(("Total outstanding", kes(d["total_due"])))

    for label, value in rows:
        lines = simpleSplit(t(value), "Helvetica", 9.5, right - left - label_w) or [""]
        if y < 40 * mm:
            c.showPage()
            y = h - 16 * mm
        c.setFont("Helvetica-Bold", 9.5)
        c.drawString(left, y, label)
        c.setFont("Helvetica", 9.5)
        for line in lines:
            c.drawString(left + label_w, y, line)
            y -= 4.6 * mm
        y -= 1.4 * mm

    y -= 8 * mm
    c.setFont("Helvetica", 9)
    c.drawString(left, y, "Signed for the school: ______________________")
    y -= 7 * mm
    c.setFont("Helvetica-Oblique", 8)
    c.drawString(left, y, "Thank you. Issued on " + d["issued_on"] + ".")

    if d["voided"]:
        c.saveState()
        c.setFillColorRGB(0.8, 0.1, 0.1, alpha=0.25)
        c.setFont("Helvetica-Bold", 70)
        c.translate(w / 2, h / 2)
        c.rotate(35)
        c.drawCentredString(0, 0, "VOID")
        c.restoreState()

    c.showPage()
    c.save()
    return buf.getvalue()


def register(app, supabase, limiter, ctx):
    # Fees are admin only. To let office staff handle fees too, change the
    # next line to: admin_required = ctx.office_required
    admin_required = ctx.admin_required
    fetch_all = ctx.fetch_all
    parse_day = ctx.parse_day
    parent_required, my_child = make_parent_tools(supabase)
    school_name = os.getenv("SCHOOL_NAME", "Greenfield Academy")
    school_contact = os.getenv("SCHOOL_CONTACT", "")

    # ---------- small lookups ----------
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

    def structure_rows(term_id):
        return (
            supabase.table("school_fee_structure").select(STRUCT_COLS)
            .eq("term_id", term_id).execute().data
        )

    def class_grades(class_ids):
        if not class_ids:
            return {}
        rows = (
            supabase.table("school_classes").select("id,grade_id")
            .in_("id", list(class_ids)).execute().data
        )
        return {r["id"]: r["grade_id"] for r in rows}

    def student_grade(sid):
        st = (
            supabase.table("school_students").select("class_id")
            .eq("id", sid).limit(1).execute().data
        )
        if not st or not st[0]["class_id"]:
            return None
        return class_grades([st[0]["class_id"]]).get(st[0]["class_id"])

    def contacts_of(sid):
        r = (
            supabase.table("school_students")
            .select("father_name,mother_name,guardian_name")
            .eq("id", sid).limit(1).execute().data
        )
        if not r:
            return []
        r = r[0]
        out = []
        for rel, key in (("Father", "father_name"), ("Mother", "mother_name"), ("Guardian", "guardian_name")):
            if r.get(key):
                out.append({"name": r[key], "relation": rel, "label": r[key] + " (" + rel + ")"})
        return out

    def targets(class_id, grade_id):
        """Active students in a class, or in every class of a grade."""
        if class_id:
            classes = (
                supabase.table("school_classes").select("id,grade_id")
                .eq("id", class_id).execute().data
            )
        else:
            classes = (
                supabase.table("school_classes").select("id,grade_id")
                .eq("grade_id", grade_id).execute().data
            )
        cmap = {c["id"]: c["grade_id"] for c in classes}
        studs = []
        if cmap:
            studs = fetch_all(
                lambda: supabase.table("school_students").select("id,class_id")
                .eq("status", "active").in_("class_id", list(cmap)).order("id")
            )
        return studs, cmap

    def existing_by_student(ids, term_id):
        have = {}
        for part in chunks(ids):
            for r in fetch_all(
                lambda part=part: supabase.table("school_fee_items")
                .select("student_id,category").eq("term_id", term_id)
                .in_("student_id", part).order("id")
            ):
                have.setdefault(r["student_id"], set()).add(r["category"].lower())
        return have

    def parse_target(data):
        try:
            class_id = int(data["class_id"]) if data.get("class_id") not in (None, "") else None
            grade_id = int(data["grade_id"]) if data.get("grade_id") not in (None, "") else None
        except (TypeError, ValueError):
            return None, None
        return class_id, grade_id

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

    # ---------- receipts ----------
    def receipt_data(pid, student_id=None):
        """Everything a receipt shows. With student_id set (parents), the
        payment must belong to that child and must not be voided."""
        rows = (
            supabase.table("school_fee_payments")
            .select("id,item_id,student_id,amount,paid_on,method,reference,paid_by,voided_at,void_reason")
            .eq("id", pid).limit(1).execute().data
        )
        if not rows:
            return None
        p = rows[0]
        if student_id is not None and (p["student_id"] != student_id or p["voided_at"]):
            return None
        item = (
            supabase.table("school_fee_items").select("id,term_id,category,amount")
            .eq("id", p["item_id"]).limit(1).execute().data
        )
        if not item:
            return None
        item = item[0]
        term = term_row(item["term_id"])
        st = (
            supabase.table("school_students").select("id,full_name,admission_no,class_id")
            .eq("id", p["student_id"]).limit(1).execute().data
        )
        if not st or not term:
            return None
        st = st[0]
        cname = ""
        if st["class_id"]:
            c = (
                supabase.table("school_classes").select("name")
                .eq("id", st["class_id"]).limit(1).execute().data
            )
            cname = c[0]["name"] if c else ""
        earlier = (
            supabase.table("school_fee_payments").select("amount")
            .eq("item_id", item["id"]).is_("voided_at", "null").lte("id", pid).execute().data
        )
        led = ledger(st["id"], term)
        paid_by = p["paid_by"]
        if not paid_by:
            cs = contacts_of(st["id"])
            paid_by = cs[0]["label"] if cs else ""
        return {
            "school": school_name, "contact": school_contact,
            "receipt": receipt_no(pid), "paid_on": p["paid_on"], "amount": p["amount"],
            "words": amount_in_words(p["amount"]), "method": p["method"] or "",
            "reference": p["reference"] or "", "paid_by": paid_by, "student": st["full_name"],
            "admission_no": st["admission_no"], "class_name": cname, "term": term["name"],
            "category": item["category"], "fee_total": item["amount"],
            "fee_balance": item["amount"] - sum(r["amount"] for r in earlier),
            "total_due": led["due"], "voided": bool(p["voided_at"]),
            "void_reason": p["void_reason"] or "", "issued_on": date.today().isoformat(),
        }

    def pdf_response(card):
        try:
            data = build_pdf(card)
        except ImportError:
            return jsonify(error="PDF downloads aren't set up yet. Use Print, then choose Save as PDF."), 503
        return Response(data, mimetype="application/pdf", headers={
            "Content-Disposition": 'attachment; filename="' + card["receipt"] + '.pdf"',
            "Cache-Control": "no-store",
        })

    @app.get("/school/api/admin/fees/payments/<int:pid>/receipt")
    @limiter.limit("60 per minute")
    @admin_required
    def fees_receipt(pid):
        try:
            d = receipt_data(pid)
            if not d:
                return jsonify(error="Not found"), 404
            return jsonify(d)
        except Exception:
            app.logger.exception("fees receipt failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/admin/fees/payments/<int:pid>/receipt.pdf")
    @limiter.limit("30 per minute")
    @admin_required
    def fees_receipt_pdf(pid):
        try:
            d = receipt_data(pid)
            if not d:
                return jsonify(error="Not found"), 404
            return pdf_response(d)
        except Exception:
            app.logger.exception("fees receipt pdf failed")
            return jsonify(error="Service unavailable"), 503

    # ---------- admin: the fee structure of a term ----------
    @app.get("/school/api/admin/fees/structure")
    @limiter.limit("60 per minute")
    @admin_required
    def fees_structure():
        term_id = request.args.get("term", type=int)
        if term_id is None:
            return jsonify(error="Choose a term."), 400
        try:
            rows = structure_rows(term_id)
            grades = {
                g_["id"]: g_["name"]
                for g_ in supabase.table("school_grades").select("id,name").execute().data
            }
            rows.sort(key=lambda r: (r["category"].lower(), r["grade_id"] or 0))
            return jsonify(items=[
                dict(r, grade_name=grades.get(r["grade_id"], "") if r["grade_id"] else "All grades")
                for r in rows
            ])
        except Exception:
            app.logger.exception("fees structure failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/admin/fees/structure")
    @limiter.limit("30 per minute")
    @admin_required
    def fees_structure_add():
        data = request.get_json(silent=True) or {}
        try:
            term_id = int(data.get("term_id"))
        except (TypeError, ValueError):
            return jsonify(error="Choose a term."), 400
        category = clean_category(data.get("category"))
        amount = money(data.get("amount"))
        kind = data.get("kind")
        if not category:
            return jsonify(error="Enter a fee name (letters and numbers, up to 40 characters)."), 400
        if not amount:
            return jsonify(error="Enter a whole amount in shillings, up to 10,000,000."), 400
        if kind not in KINDS:
            return jsonify(error="Choose compulsory or optional."), 400
        grade_id = None
        if data.get("grade_id") not in (None, ""):
            try:
                grade_id = int(data.get("grade_id"))
            except (TypeError, ValueError):
                return jsonify(error="Choose a valid grade."), 400
        try:
            if not term_row(term_id):
                return jsonify(error="Term not found"), 404
            if grade_id is not None and not supabase.table("school_grades").select("id").eq("id", grade_id).limit(1).execute().data:
                return jsonify(error="That grade no longer exists."), 404
            supabase.table("school_fee_structure").insert({
                "term_id": term_id, "grade_id": grade_id, "category": category,
                "amount": amount, "kind": kind,
            }).execute()
            return jsonify(ok=True), 201
        except Exception as e:
            if "duplicate" in str(e).lower():
                return jsonify(error="That fee is already in this term's structure for that grade."), 409
            app.logger.exception("fees structure add failed")
            return jsonify(error="Service unavailable"), 503

    @app.put("/school/api/admin/fees/structure/<int:eid>")
    @limiter.limit("30 per minute")
    @admin_required
    def fees_structure_edit(eid):
        data = request.get_json(silent=True) or {}
        amount = money(data.get("amount"))
        kind = data.get("kind")
        if not amount:
            return jsonify(error="Enter a whole amount in shillings, up to 10,000,000."), 400
        if kind not in KINDS:
            return jsonify(error="Choose compulsory or optional."), 400
        try:
            done = (
                supabase.table("school_fee_structure").update({"amount": amount, "kind": kind})
                .eq("id", eid).execute().data
            )
            if not done:
                return jsonify(error="Not found"), 404
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("fees structure edit failed")
            return jsonify(error="Service unavailable"), 503

    @app.delete("/school/api/admin/fees/structure/<int:eid>")
    @limiter.limit("30 per minute")
    @admin_required
    def fees_structure_delete(eid):
        try:
            supabase.table("school_fee_structure").delete().eq("id", eid).execute()
            return jsonify(ok=True)
        except Exception:
            app.logger.exception("fees structure delete failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/admin/fees/structure/copy")
    @limiter.limit("10 per minute")
    @admin_required
    def fees_structure_copy():
        data = request.get_json(silent=True) or {}
        try:
            from_id = int(data.get("from_term_id"))
            to_id = int(data.get("to_term_id"))
        except (TypeError, ValueError):
            return jsonify(error="Choose both terms."), 400
        if from_id == to_id:
            return jsonify(error="Choose a different term to copy from."), 400
        try:
            if not term_row(from_id) or not term_row(to_id):
                return jsonify(error="Term not found"), 404
            have = {(r["grade_id"], r["category"].lower()) for r in structure_rows(to_id)}
            new_rows = [
                {"term_id": to_id, "grade_id": r["grade_id"], "category": r["category"],
                 "amount": r["amount"], "kind": r["kind"]}
                for r in structure_rows(from_id)
                if (r["grade_id"], r["category"].lower()) not in have
            ]
            for part in chunks(new_rows):
                supabase.table("school_fee_structure").insert(part).execute()
            return jsonify(copied=len(new_rows))
        except Exception:
            app.logger.exception("fees structure copy failed")
            return jsonify(error="Service unavailable"), 503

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

    # ---------- admin: charge fees from the structure ----------
    @app.post("/school/api/admin/fees/charge")
    @limiter.limit("20 per minute")
    @admin_required
    def fees_charge():
        data = request.get_json(silent=True) or {}
        try:
            term_id = int(data.get("term_id"))
            structure_id = int(data.get("structure_id"))
        except (TypeError, ValueError):
            return jsonify(error="Choose a term and a fee."), 400
        class_id, grade_id = parse_target(data)
        if not class_id and not grade_id:
            return jsonify(error="Choose who to charge."), 400
        try:
            entry = (
                supabase.table("school_fee_structure").select(STRUCT_COLS)
                .eq("id", structure_id).eq("term_id", term_id).limit(1).execute().data
            )
            if not entry:
                return jsonify(error="That fee isn't in this term's fee structure."), 404
            entry = entry[0]
            cat = entry["category"]
            studs, cmap = targets(class_id, grade_id)
            own = {(r["grade_id"], r["category"].lower())
                   for r in structure_rows(term_id) if r["grade_id"] is not None}
            eligible = []
            for s in studs:
                gr = cmap.get(s["class_id"])
                if entry["grade_id"] is not None and gr != entry["grade_id"]:
                    continue
                if entry["grade_id"] is None and (gr, cat.lower()) in own:
                    continue  # that grade has its own amount for this fee
                eligible.append(s["id"])
            have = existing_by_student(eligible, term_id)
            new_rows = [
                {"student_id": i, "term_id": term_id, "category": cat, "amount": entry["amount"]}
                for i in eligible if cat.lower() not in have.get(i, set())
            ]
            for part in chunks(new_rows):
                supabase.table("school_fee_items").insert(part).execute()
            return jsonify(created=len(new_rows), skipped=len(eligible) - len(new_rows),
                           other_grade=len(studs) - len(eligible))
        except Exception:
            app.logger.exception("fees charge failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/admin/fees/apply")
    @limiter.limit("10 per minute")
    @admin_required
    def fees_apply():
        data = request.get_json(silent=True) or {}
        try:
            term_id = int(data.get("term_id"))
        except (TypeError, ValueError):
            return jsonify(error="Choose a term."), 400
        class_id, grade_id = parse_target(data)
        if not class_id and not grade_id:
            return jsonify(error="Choose who to charge."), 400
        try:
            if not term_row(term_id):
                return jsonify(error="Term not found"), 404
            rows = structure_rows(term_id)
            if not rows:
                return jsonify(error="Set up this term's fee structure first."), 400
            studs, cmap = targets(class_id, grade_id)
            have = existing_by_student([s["id"] for s in studs], term_id)
            new_rows = []
            for s in studs:
                for e in applicable(rows, cmap.get(s["class_id"])):
                    if e["kind"] == "compulsory" and e["category"].lower() not in have.get(s["id"], set()):
                        new_rows.append({"student_id": s["id"], "term_id": term_id,
                                         "category": e["category"], "amount": e["amount"]})
            for part in chunks(new_rows):
                supabase.table("school_fee_items").insert(part).execute()
            return jsonify(created=len(new_rows), students=len(studs))
        except Exception:
            app.logger.exception("fees apply failed")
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
                contacts=contacts_of(sid), term=term, **ledger(sid, term),
            )
        except Exception:
            app.logger.exception("fees student failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/admin/fees/students/<int:sid>/options")
    @limiter.limit("60 per minute")
    @admin_required
    def fees_options(sid):
        term_id = request.args.get("term", type=int)
        if term_id is None:
            return jsonify(error="Choose a term."), 400
        try:
            if not supabase.table("school_students").select("id").eq("id", sid).limit(1).execute().data:
                return jsonify(error="Not found"), 404
            entries = applicable(structure_rows(term_id), student_grade(sid))
            have = existing_by_student([sid], term_id).get(sid, set())
            return jsonify([
                {"id": e["id"], "category": e["category"], "amount": e["amount"], "kind": e["kind"]}
                for e in entries if e["category"].lower() not in have
            ])
        except Exception:
            app.logger.exception("fees options failed")
            return jsonify(error="Service unavailable"), 503

    @app.post("/school/api/admin/fees/students/<int:sid>/items")
    @limiter.limit("30 per minute")
    @admin_required
    def fees_add_item(sid):
        data = request.get_json(silent=True) or {}
        try:
            term_id = int(data.get("term_id"))
            structure_id = int(data.get("structure_id"))
        except (TypeError, ValueError):
            return jsonify(error="Choose a term and a fee."), 400
        try:
            if not term_row(term_id):
                return jsonify(error="Term not found"), 404
            if not supabase.table("school_students").select("id").eq("id", sid).limit(1).execute().data:
                return jsonify(error="Not found"), 404
            entries = applicable(structure_rows(term_id), student_grade(sid))
            entry = next((e for e in entries if e["id"] == structure_id), None)
            if not entry:
                return jsonify(error="That fee isn't available to this student this term."), 400
            supabase.table("school_fee_items").insert({
                "student_id": sid, "term_id": term_id,
                "category": entry["category"], "amount": entry["amount"],
            }).execute()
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
        paid_by = str(data.get("paid_by") or "").strip()[:80]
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
            if not paid_by:
                # Fill in the first registered parent or guardian automatically
                cs = contacts_of(item[0]["student_id"])
                paid_by = cs[0]["label"] if cs else ""
            row = supabase.table("school_fee_payments").insert({
                "item_id": iid, "student_id": item[0]["student_id"], "amount": amount,
                "paid_on": day.isoformat(), "method": method, "reference": reference or None,
                "paid_by": paid_by or None, "recorded_by": g.staff["id"],
            }).execute().data[0]
            return jsonify(id=row["id"], receipt=receipt_no(row["id"])), 201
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
            charged = {i["category"].lower() for i in led["items"]}
            structure = [
                {"category": e["category"], "amount": e["amount"], "kind": e["kind"],
                 "charged": e["category"].lower() in charged}
                for e in applicable(structure_rows(term_id), student_grade(sid))
            ]
            led["items"] = [
                {k: i[k] for k in ("category", "amount", "paid", "balance")} for i in led["items"]
            ]
            led["payments"] = [
                {k: p[k] for k in ("id", "receipt", "category", "amount", "paid_on", "method", "reference")}
                for p in led["payments"] if not p["voided"]
            ]
            return jsonify(term={"name": term["name"]}, structure=structure, **led)
        except Exception:
            app.logger.exception("parent fees failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/parent/children/<int:sid>/payments/<int:pid>/receipt")
    @limiter.limit("60 per minute")
    @parent_required
    def parent_receipt(sid, pid):
        try:
            if not my_child(sid):
                return jsonify(error="Not found"), 404
            d = receipt_data(pid, student_id=sid)
            if not d:
                return jsonify(error="Not found"), 404
            return jsonify(d)
        except Exception:
            app.logger.exception("parent receipt failed")
            return jsonify(error="Service unavailable"), 503

    @app.get("/school/api/parent/children/<int:sid>/payments/<int:pid>/receipt.pdf")
    @limiter.limit("30 per minute")
    @parent_required
    def parent_receipt_pdf(sid, pid):
        try:
            if not my_child(sid):
                return jsonify(error="Not found"), 404
            d = receipt_data(pid, student_id=sid)
            if not d:
                return jsonify(error="Not found"), 404
            return pdf_response(d)
        except Exception:
            app.logger.exception("parent receipt pdf failed")
            return jsonify(error="Service unavailable"), 503
