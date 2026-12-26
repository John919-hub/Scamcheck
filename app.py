"""Scam Check: web app.  Run with:  python app.py"""
import os
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from flask import Flask, jsonify, request

from checker import AIChecker, Checker, Lenders, ReportStore, load_official

BASE = Path(__file__).resolve().parent


class RateLimiter:
    """Simple per-key sliding window. In memory, so it resets on restart and is per process."""

    def __init__(self, limit, window):
        self.limit, self.window = limit, window
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key):
        now = time.time()
        with self.lock:
            q = self.hits[key]
            while q and q[0] <= now - self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


def build_checker():
    ai = AIChecker(
        api_key=os.environ.get("ANTHROPIC_API_KEY", ""),
        model=os.environ.get("SCAMCHECK_MODEL", "claude-haiku-5-5"),
        version=os.environ.get("ANTHROPIC_VERSION", "2026-10-21"),
        workspace_id=os.environ.get("ANTHROPIC_WORKSPACE_ID", ""),
    )
    return Checker(
        lenders=Lenders(BASE / "data" / "lenders.json"),
        reports=ReportStore(
            BASE / "data" / "reports.db",
            BASE / "data" / "secret.key",
            threshold=int(os.environ.get("SCAMCHECK_REPORT_THRESHOLD", "3")),
        ),
        official=load_official(BASE / "data" / "official.json"),
        ai=ai,
    )


def create_app(checker=None, checks_per_hour=60):
    app = Flask(__name__, static_folder="static", static_url_path="/static")
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    checker = checker or build_checker()
    check_limit = RateLimiter(checks_per_hour, 3600)
    report_limit = RateLimiter(30, 3600)

    def who():
        # Behind a proxy (nginx, Render, Railway...) configure it to pass the real client
        # address, e.g. with werkzeug's ProxyFix, otherwise everyone looks like one person.
        return request.remote_addr or "unknown"

    def payload():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return None, None
        text, sender = data.get("text", ""), data.get("sender", "")
        if not isinstance(text, str) or not isinstance(sender, str):
            return None, None
        return text, sender

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    @app.get("/api/health")
    def health():
        return jsonify(ok=True, ai=bool(checker.ai and checker.ai.enabled),
                       lenders_complete=checker.lenders.complete)

    @app.post("/api/check")
    def check():
        text, sender = payload()
        if text is None:
            return jsonify(error="bad_request"), 400
        if not (text.strip() or sender.strip()):
            return jsonify(error="empty"), 400
        if not check_limit.allow(who()):
            return jsonify(error="rate_limited"), 429
        return jsonify(checker.check(text or sender, sender if text else ""))

    @app.post("/api/report")
    def report():
        data = request.get_json(silent=True)
        text, sender = payload()
        if text is None or not isinstance(data, dict) or data.get("confirm") is not True:
            return jsonify(error="bad_request"), 400
        if not report_limit.allow(who()):
            return jsonify(error="rate_limited"), 429
        return jsonify(checker.report(text or sender, sender if text else "", who()))

    @app.errorhandler(413)
    def too_big(_):
        return jsonify(error="too_large"), 413

    @app.errorhandler(404)
    def not_found(_):
        return jsonify(error="not_found"), 404

    return app


if __name__ == "__main__":
    app = create_app()
    port = int(os.environ.get("PORT", "5000"))
    print(f"Scam Check running on http://127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port, debug=False)
