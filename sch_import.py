import csv
import io
import re

from flask import jsonify, request

MAX_CHARS = 300000
MAX_ROWS = 500
ALIASES = {
    "admission_number": "admission_no", "adm_no": "admission_no", "admission": "admission_no",
    "name": "full_name", "student_name": "full_name",
    "class_name": "class", "stream": "class",
}


def register_import(app, supabase, limiter, office_required, clean_record, students_cfg, fetch_all):

    cfg = dict(students_cfg)
    cfg["fks"] = {}  # classes are matched by name below, with one lookup for the whole file

    def header_name(h):
        n = re.sub(r"[^a-z0-9]+", "_", str(h or "").strip().lower()).strip("_")
        return ALIASES.get(n, n)

    def read_rows(text):
        text = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
        first = next((l for l in text.split("\n") if l.strip()), "")
        delim = ";" if first.count(";") > first.count(",") else ","
        return [r for r in csv.reader(io.StringIO(text), delimiter=delim) if any(c.strip() for c in r)]

    @app.post("/school/api/admin/students/import")
    @limiter.limit("10 per minute")
    @office_required
    def students_import():
        data = request.get_json(silent=True) or {}
        text = data.get("csv")
        commit = data.get("commit") is True
        if not isinstance(text, str) or not text.strip():
            return jsonify(error="Add your list first."), 400
        if len(text) > MAX_CHARS:
            return jsonify(error="That list is too big. Import up to 500 students at a time."), 400
        try:
            rows = read_rows(text)
        except csv.Error:
            return jsonify(error="That doesn't look like a CSV file."), 400
        if len(rows) < 2:
            return jsonify(error="The list needs a header row and at least one student."), 400
        header = [header_name(h) for h in rows[0]]
        for need in ("admission_no", "full_name"):
            if need not in header:
                return jsonify(error="The first row must include a column called " + need + "."), 400
        body = rows[1:]
        if len(body) > MAX_ROWS:
            return jsonify(error="Import up to 500 students at a time."), 400

        try:
            classes = {
                c["name"].strip().lower(): c["id"]
                for c in supabase.table("school_classes").select("id,name").limit(1000).execute().data
            }
            existing = {
                str(r["admission_no"]).lower()
                for r in fetch_all(
                    lambda: supabase.table("school_students").select("admission_no").order("id")
                )
                if r["admission_no"]
            }
        except Exception:
            app.logger.exception("student import lookup failed")
            return jsonify(error="Service unavailable"), 503

        errors, good, seen = [], [], {}
        for n, cells in enumerate(body, start=2):  # n matches the spreadsheet row number
            row = {header[j]: cells[j].strip() for j in range(min(len(header), len(cells)))}
            payload = {f: row.get(f, "") for f in cfg["fields"] if f != "class_id"}
            payload["class_id"] = ""
            record, err = clean_record(cfg, payload)
            if err:
                errors.append({"row": n, "message": err})
                continue
            class_name = row.get("class", "")
            if class_name:
                cid = classes.get(class_name.lower())
                if not cid:
                    errors.append({"row": n, "message": "Unknown class: " + class_name[:40]})
                    continue
                record["class_id"] = cid
            adm = record["admission_no"].lower()
            if adm in existing:
                errors.append({"row": n, "message": "Admission number " + record["admission_no"] + " already exists."})
                continue
            if adm in seen:
                errors.append({"row": n, "message": "Same admission number as row " + str(seen[adm]) + "."})
                continue
            seen[adm] = n
            good.append(record)

        if not commit:
            return jsonify(rows=len(body), ok=len(good), errors=errors[:100],
                           more_errors=max(0, len(errors) - 100))
        if errors:
            return jsonify(error="Fix the problems first. Nothing was imported."), 400

        done = 0
        try:
            for i in range(0, len(good), 100):
                chunk = good[i:i + 100]
                supabase.table("school_students").insert(chunk).execute()
                done += len(chunk)
        except Exception:
            app.logger.exception("student import failed")
            return jsonify(
                error="The import stopped after " + str(done) + " student(s). Check the list again to see what is left.",
                imported=done,
            ), 503
        return jsonify(imported=done)
