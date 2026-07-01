import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import create_app, socketio

app = create_app()

if __name__ == '__main__':
    print("""
╔══════════════════════════════════════════════════════════════╗
║      🛡  SecureChat  —  AI Malicious Link Detector           ║
╠══════════════════════════════════════════════════════════════╣
║  Layer 1 : DistilBERT  (distilbert_best.pt)                  ║
║  Layer 2 : XGBoost     (xgb_model.json + preprocessor.pkl)  ║
║  Sandbox : Controlled HTTP + Behavioral Analysis             ║
╚══════════════════════════════════════════════════════════════╝

  Open → http://localhost:5000
  Open multiple browser tabs with different accounts to test multi-user chat.
""")
    socketio.run(app, host='0.0.0.0', port=5000, debug=False,
                 use_reloader=False, allow_unsafe_werkzeug=True)
