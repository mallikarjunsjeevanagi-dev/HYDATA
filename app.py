"""TrustMesh Flask application entrypoint."""

from __future__ import annotations

import logging
import time
from typing import Optional, Type

from flask import Flask, jsonify

from backend.admin_manager import AdminManager
from backend.database import DatabaseManager
from backend.device_manager import DeviceManager
from backend.routes import api_bp, web_bp
from config import Config

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


def create_app(config_class: Type[Config] = Config, db_path: Optional[str] = None) -> Flask:
    """Application factory creating and wiring the TrustMesh Flask gateway."""
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_object(config_class)
    if db_path:
        app.config["DATABASE_PATH"] = db_path

    db = DatabaseManager(app.config["DATABASE_PATH"])
    db.init_db()

    device_manager = DeviceManager(
        db=db,
        master_key=app.config["MASTER_KEY"],
        sensor_specs=app.config["SENSOR_SPECS"],
        enable_anomaly_detection=app.config["ENABLE_ANOMALY_DETECTION"],
        max_outstanding_challenges=app.config.get("MAX_OUTSTANDING_CHALLENGES_PER_DEVICE", 5),
        challenge_rate_limit_count=app.config.get("CHALLENGE_RATE_LIMIT_COUNT", 15),
        challenge_rate_limit_window_seconds=app.config.get("CHALLENGE_RATE_LIMIT_WINDOW_SECONDS", 60),
        challenge_retention_seconds=app.config.get("CHALLENGE_CLEANUP_RETENTION_SECONDS", 3600),
    )

    admin_manager = AdminManager(
        db=db,
        master_key=app.config["MASTER_KEY"],
        device_manager=device_manager,
    )

    app.extensions["db"] = db
    app.extensions["device_manager"] = device_manager
    app.extensions["admin_manager"] = admin_manager
    app.extensions["start_time"] = time.time()

    app.register_blueprint(web_bp)
    app.register_blueprint(api_bp)

    @app.errorhandler(404)
    def handle_404(_err: Exception) -> tuple[object, int]:
        return jsonify({"error": "NOT_FOUND", "message": "Resource not found."}), 404

    @app.errorhandler(405)
    def handle_405(_err: Exception) -> tuple[object, int]:
        return jsonify({"error": "METHOD_NOT_ALLOWED", "message": "HTTP method not allowed."}), 405

    @app.errorhandler(500)
    def handle_500(_err: Exception) -> tuple[object, int]:
        return (
            jsonify({"error": "INTERNAL_ERROR", "message": "An unexpected server error occurred."}),
            500,
        )

    return app


app = create_app()

if __name__ == "__main__":
    app.run(
        host=app.config["HOST"],
        port=app.config["PORT"],
        debug=app.config["DEBUG"],
        threaded=True,
    )
