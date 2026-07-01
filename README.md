# 🛡 SecureChat — AI Malicious Link Detector

A production-grade WhatsApp-like messaging app with real-time dual-layer AI threat detection.

## Architecture
- **Layer 1**: DistilBERT (`distilbert_best.pt`) — Static URL classification (benign / phishing / malware)
- **Layer 2**: XGBoost (`xgb_model.json`) — Behavioral sandbox analysis
- **Adaptive Fusion**: Dynamically combines both layers based on confidence

---

## Setup
> ⚠️ Model weights (ml_models/) are not included in this repo due to size (255MB).
> Download from: [Google Drive link here]

### 1. Place Your Model Files

```
ml_models/
├── transformer/
│   ├── distilbert_best.pt        ← your trained model
│   ├── tokenizer.json            ← your tokenizer
│   └── tokenizer_config.json     ← your tokenizer config
└── layer2/
    ├── xgb_model.json            ← your XGBoost model
    └── preprocessor.pkl          ← your sklearn preprocessor
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

> For QR code scanning on Linux:
> ```bash
> sudo apt-get install libzbar0
> ```

### 3. Run the Server

```bash
python run.py
```

Open: **http://localhost:5000**

### 4. Multi-User Testing

Open **multiple browser windows/tabs** — register separate accounts in each to simulate real-time chat between users.

---

## Features

| Feature | Description |
|---|---|
| 💬 Real-time chat | WhatsApp-exact dark UI, socket.io |
| 🤖 DistilBERT (L1) | Classifies URLs as benign/phishing/malware |
| 🌐 HTTP Sandbox (L2) | Follows redirects, checks DOM, detects login forms |
| ⚡ XGBoost (L2) | Classifies behavioral features |
| 🔀 Adaptive Fusion | Combines L1+L2 with dynamic weighting |
| 🔒 Sandbox Viewer | Opens links in isolated iframe with security headers |
| 📱 QR Decoder | Extracts URLs from QR code images |
| 📄 Document Parser | Extracts URLs from PDF, DOCX, XLSX, HTML |
| 📊 Dashboard | Real-time threat analytics |
| 💾 SQLite | All data persisted locally |

## URL Color Coding

- 🟢 **Blue/Green chip** = Safe (verified by AI)  
- 🟡 **Yellow chip** = Suspicious (may be phishing)  
- 🔴 **Red chip** = Malicious (malware or phishing confirmed)  
- ⟳ **Spinning** = Currently scanning

All links open in **Sandbox mode** — links are never opened directly in your browser.

## Model Notes

If model files are not present, the system uses built-in **heuristic rules** as fallback so the app is always functional. Drop in your trained models for production accuracy.

The DistilBERT model loader handles:
- Full model saved with `torch.save(model, path)` 
- State dict saved with `torch.save(model.state_dict(), path)`
- Wrapped dict `{'model_state_dict': ..., 'state_dict': ...}`
