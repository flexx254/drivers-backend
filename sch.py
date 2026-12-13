from flask import jsonify, request
from flask_jwt_extended import verify_jwt_in_request, get_jwt


def register_school(app, supabase, limiter):

    # Public routes may only expose these columns
    PUBLIC = {
        "school_announcements": ("id,title,body,created_at", "created_at", True),
        "school_teachers": ("id,full_name,subject", "full_name", False),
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

    # School tokens must never work on driver routes
    @app.before_request
    def school_block_school_tokens_elsewhere():
        if request.path.startswith("/school/"):
            return
        try:
            verify_jwt_in_request(optional=True)
            if get_jwt().get("scope") == "school":
                return jsonify(error="Forbidden"), 403
        except Exception:
            pass

    @app.get("/school/api/news")
    @limiter.limit("60 per minute")
    def school_news():
        return jsonify(public_rows("school_announcements", get_limit()))

    @app.get("/school/api/teachers")
    @limiter.limit("60 per minute")
    def school_teachers():
        return jsonify(public_rows("school_teachers", get_limit()))
