import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from flask import Flask, send_from_directory, jsonify
from . import config, db


def create_app():
    db.migrate()
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = config.MAX_UPLOAD_MB * 1024 * 1024
    from .api import bp
    app.register_blueprint(bp, url_prefix="/api")

    @app.route("/")
    def index():
        return send_from_directory(config.FRONTEND_DIR, "index.html")

    @app.route("/<path:p>")
    def static_files(p):
        if p.startswith("api/"):
            return jsonify(error="not found"), 404
        return send_from_directory(config.FRONTEND_DIR, p)

    @app.errorhandler(413)
    def too_big(e):
        return jsonify(error="Upload exceeds MAX_UPLOAD_MB"), 413

    @app.errorhandler(Exception)
    def err(e):
        from werkzeug.exceptions import HTTPException
        if isinstance(e, HTTPException):
            return jsonify(error=e.description), e.code
        app.logger.exception("unhandled")
        return jsonify(error="Internal error: %s" % e), 500

    # register models found on disk
    try:
        from ml import classifier
        c = db.connect()
        for m in classifier.list_models():
            if not c.execute("SELECT 1 FROM models WHERE version=?", (m["version"],)).fetchone():
                c.execute("INSERT INTO models(version,algorithm,block_size,model_sha256,metrics,active,created_at) VALUES(?,?,?,?,?,0,?)",
                          (m["version"], m["algorithm"], m["block_size"], m["model_sha256"], json.dumps(m), m["created_utc"]))
        if not c.execute("SELECT 1 FROM models WHERE active=1").fetchone():
            c.execute("UPDATE models SET active=1 WHERE id=(SELECT id FROM models ORDER BY CASE WHEN algorithm='random_forest' THEN 0 ELSE 1 END, id DESC LIMIT 1)")
        c.commit(); c.close()
    except Exception as e:
        print("model registration skipped:", e)
    return app
