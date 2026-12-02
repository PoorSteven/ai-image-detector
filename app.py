"""应用工厂。所有入口（run.py / wsgi.py / 测试）都从这里拿 app。"""

from __future__ import annotations

import logging

from flask import Flask, jsonify

import config
import store.db as db


def create_app(name: str = __name__) -> Flask:
    app = Flask(name, template_folder=str(config.BASE_DIR / "demo" / "templates"),
                static_folder=str(config.BASE_DIR / "demo" / "static"))

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    db.init()

    from api.demo import bp as demo_bp
    from api.routes import bp
    app.register_blueprint(bp)
    app.register_blueprint(demo_bp)

    @app.after_request
    def harden(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        # demo 页有上传框和表单，收紧 CSP；禁用 CDN 也正因为此
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; object-src 'none'; frame-ancestors 'none'"
        )
        return resp

    @app.errorhandler(404)
    def _404(e):
        return jsonify({"error": "not_found"}), 404

    @app.errorhandler(405)
    def _405(e):
        return jsonify({"error": "method_not_allowed"}), 405

    @app.errorhandler(413)
    def _413(e):
        return jsonify({"error": "file_too_large", "max_bytes": config.MAX_BYTES}), 413

    @app.errorhandler(500)
    def _500(e):
        return jsonify({"error": "internal_error"}), 500

    return app
