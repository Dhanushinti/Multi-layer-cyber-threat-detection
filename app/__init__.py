import os, logging
from flask import Flask, session
from flask_socketio import SocketIO

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(name)s] %(levelname)s: %(message)s'
)

socketio = SocketIO()

def create_app():
    app = Flask(__name__, template_folder='templates', static_folder='static')

    from config import Config
    app.config.from_object(Config)
    os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)

    # Make all sessions permanent so they survive restarts
    @app.before_request
    def make_session_permanent():
        session.permanent = True

    socketio.init_app(
        app,
        async_mode='threading',
        cors_allowed_origins='*',
        logger=False,
        engineio_logger=False,
        # Ping/pong to detect dead connections quickly
        ping_timeout=20,
        ping_interval=10,
    )

    from app.database import init_db
    init_db()

    from app.analysis.model_loader import get_l1, get_l2
    get_l1()
    get_l2()

    from app.routes import bp
    app.register_blueprint(bp)

    from app import sockets  # noqa — registers socket event handlers
    return app
