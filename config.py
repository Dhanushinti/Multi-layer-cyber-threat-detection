import os

BASE = os.path.abspath(os.path.dirname(__file__))

class Config:
    # FIXED key — never regenerate, sessions survive restarts
    SECRET_KEY        = os.environ.get('SECRET_KEY', 'securechat-fixed-secret-key-do-not-change-2024')
    DATABASE_PATH     = os.path.join(BASE, 'database', 'securechat.db')
    UPLOAD_FOLDER     = os.path.join(BASE, 'uploads')
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024

    # Your model paths
    TRANSFORMER_DIR   = os.path.join(BASE, 'ml_models', 'transformer')
    XGB_MODEL_PATH    = os.path.join(BASE, 'ml_models', 'layer2', 'xgb_model.json')
    PREPROCESSOR_PATH = os.path.join(BASE, 'ml_models', 'layer2', 'preprocessor.pkl')

    LABEL_MAP          = {0: 'benign', 1: 'phishing', 2: 'malware'}
    CONFIDENCE_SKIP_L2 = 0.80
    SANDBOX_TIMEOUT    = 8
    MAX_REDIRECTS      = 12
    ALLOWED_EXTENSIONS = {'pdf','docx','doc','xlsx','xls','txt','html','htm',
                          'png','jpg','jpeg','gif','bmp','webp'}
    
    # Session config
    SESSION_COOKIE_SAMESITE = 'Lax'
    SESSION_COOKIE_HTTPONLY = True
    PERMANENT_SESSION_LIFETIME = 86400 * 30  # 30 days
