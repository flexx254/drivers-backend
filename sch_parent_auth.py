from functools import wraps

from flask import g, jsonify
from flask_jwt_extended import get_jwt, verify_jwt_in_request


def make_parent_tools(supabase):
    """Parent sign-in check and "is this my child?" check, shared by features."""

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

    return parent_required, my_child
