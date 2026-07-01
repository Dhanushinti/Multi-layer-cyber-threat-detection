"""
WSGI entry point for production deployment.

Usage with Gunicorn (recommended):
    pip install gunicorn
    gunicorn -w 1 -b 0.0.0.0:5000 --worker-class geventwebsocket.gunicorn.workers.GeventWebSocketWorker wsgi:app

Or simple threading mode (development / small deployment):
    python run.py

Note: Socket.IO requires sticky sessions with multiple workers.
      Use -w 1 for simplicity, or a load balancer with session affinity.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import create_app, socketio

app = create_app()

if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=5000, allow_unsafe_werkzeug=True)
