import sqlite3, os
from datetime import datetime
from config import Config

def get_db():
    c = sqlite3.connect(Config.DATABASE_PATH)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = ON")
    c.execute("PRAGMA journal_mode = WAL")
    return c

def init_db():
    os.makedirs(os.path.dirname(Config.DATABASE_PATH), exist_ok=True)
    c = get_db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        avatar_color TEXT DEFAULT '#00a884',
        status_msg TEXT DEFAULT 'Hey there! I am using SecureChat',
        online INTEGER DEFAULT 0,
        last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS conversations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        p1 INTEGER NOT NULL, p2 INTEGER NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(p1, p2)
    );
    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        conv_id INTEGER NOT NULL,
        sender_id INTEGER NOT NULL,
        content TEXT NOT NULL,
        msg_type TEXT DEFAULT 'text',
        file_name TEXT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        is_read INTEGER DEFAULT 0,
        FOREIGN KEY(conv_id) REFERENCES conversations(id),
        FOREIGN KEY(sender_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS url_analyses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        msg_id INTEGER,
        url TEXT NOT NULL,
        l1_label TEXT, l1_conf REAL, l1_model TEXT,
        l2_label TEXT, l2_conf REAL, l2_model TEXT,
        final_label TEXT, final_conf REAL, final_verdict TEXT,
        threat_type TEXT, explanation TEXT,
        sandbox_json TEXT, duration_ms INTEGER,
        analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(msg_id) REFERENCES messages(id)
    );
    CREATE TABLE IF NOT EXISTS threat_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL, url TEXT NOT NULL,
        threat_type TEXT, verdict TEXT,
        ts TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_msg_conv ON messages(conv_id);
    CREATE INDEX IF NOT EXISTS idx_anal_msg ON url_analyses(msg_id);
    """)
    cols = {row['name'] for row in c.execute("PRAGMA table_info(messages)").fetchall()}
    if 'file_url' not in cols:
        c.execute("ALTER TABLE messages ADD COLUMN file_url TEXT")
    c.commit(); c.close()
    print("[DB] Initialized")

# ─── Users ────────────────────────────────────────────────
def create_user(username, display_name, pw_hash, color='#00a884'):
    c = get_db()
    try:
        c.execute("INSERT INTO users(username,display_name,password_hash,avatar_color) VALUES(?,?,?,?)",
                  (username, display_name, pw_hash, color))
        c.commit(); return True
    except: return False
    finally: c.close()

def get_user(username=None, user_id=None):
    c = get_db()
    if username:
        r = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    else:
        r = c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    c.close()
    return dict(r) if r else None

def set_online(user_id, online):
    c = get_db()
    c.execute("UPDATE users SET online=?, last_seen=? WHERE id=?", (int(online), datetime.utcnow(), user_id))
    c.commit(); c.close()

def all_users_except(uid):
    c = get_db()
    r = c.execute("SELECT id,username,display_name,avatar_color,status_msg,online,last_seen FROM users WHERE id!=?", (uid,)).fetchall()
    c.close(); return [dict(x) for x in r]

# ─── Conversations ─────────────────────────────────────────
def get_or_create_conv(a, b):
    if int(a) == int(b):
        raise ValueError("Cannot create a conversation with the same user")
    x, y = min(a,b), max(a,b)
    c = get_db()
    r = c.execute("SELECT id FROM conversations WHERE p1=? AND p2=?", (x,y)).fetchone()
    if r: c.close(); return r['id']
    cur = c.execute("INSERT INTO conversations(p1,p2) VALUES(?,?)", (x,y))
    c.commit(); cid = cur.lastrowid; c.close(); return cid

def get_convs_for(uid):
    c = get_db()
    rows = c.execute("""
        SELECT cv.id, u.id as other_id, u.username, u.display_name, u.avatar_color, u.online,
               (SELECT content FROM messages WHERE conv_id=cv.id ORDER BY timestamp DESC LIMIT 1) as last_msg,
               (SELECT msg_type FROM messages WHERE conv_id=cv.id ORDER BY timestamp DESC LIMIT 1) as last_type,
               (SELECT timestamp FROM messages WHERE conv_id=cv.id ORDER BY timestamp DESC LIMIT 1) as last_ts,
               (SELECT COUNT(*) FROM messages WHERE conv_id=cv.id AND is_read=0 AND sender_id!=?) as unread
        FROM conversations cv
        JOIN users u ON u.id = CASE WHEN cv.p1=? THEN cv.p2 ELSE cv.p1 END
        WHERE (cv.p1=? OR cv.p2=?) AND cv.p1 != cv.p2
        ORDER BY last_ts DESC
    """, (uid,uid,uid,uid)).fetchall()
    c.close(); return [dict(r) for r in rows]

def get_conv_participants(conv_id):
    c = get_db()
    row = c.execute("SELECT p1, p2 FROM conversations WHERE id=?", (conv_id,)).fetchone()
    c.close()
    return (row['p1'], row['p2']) if row else (None, None)

# ─── Messages ─────────────────────────────────────────────
def save_msg(conv_id, sender_id, content, msg_type='text', file_name=None, file_url=None):
    c = get_db()
    cur = c.execute(
        "INSERT INTO messages(conv_id,sender_id,content,msg_type,file_name,file_url) VALUES(?,?,?,?,?,?)",
        (conv_id, sender_id, content, msg_type, file_name, file_url)
    )
    c.commit(); mid = cur.lastrowid; c.close(); return mid

def get_msgs(conv_id, limit=50):
    c = get_db()
    msg_rows = c.execute("""
        SELECT m.*, u.display_name, u.avatar_color
        FROM messages m
        JOIN users u ON u.id=m.sender_id
        WHERE m.conv_id=?
        ORDER BY m.timestamp DESC LIMIT ?
    """, (conv_id, limit)).fetchall()

    messages = list(reversed([dict(r) for r in msg_rows]))
    if not messages:
        c.close()
        return []

    msg_ids = [m['id'] for m in messages]
    placeholders = ",".join("?" for _ in msg_ids)
    analysis_rows = c.execute(f"""
        SELECT msg_id, url, final_verdict, threat_type, final_conf, explanation,
               l1_label, l2_label, l1_model, l2_model
        FROM url_analyses
        WHERE msg_id IN ({placeholders})
        ORDER BY analyzed_at ASC, id ASC
    """, msg_ids).fetchall()
    c.close()

    severity = {'safe': 0, 'suspicious': 1, 'malicious': 2}
    best_by_msg = {}
    for row in analysis_rows:
        item = dict(row)
        current = best_by_msg.get(item['msg_id'])
        current_score = severity.get((current or {}).get('final_verdict'), -1)
        new_score = severity.get(item.get('final_verdict'), -1)
        if current is None or new_score > current_score:
            best_by_msg[item['msg_id']] = item

    for message in messages:
        best = best_by_msg.get(message['id'])
        if not best:
            continue
        message.update({
            'final_verdict': best.get('final_verdict'),
            'threat_type': best.get('threat_type'),
            'final_conf': best.get('final_conf'),
            'explanation': best.get('explanation'),
            'l1_label': best.get('l1_label'),
            'l2_label': best.get('l2_label'),
            'l1_model': best.get('l1_model'),
            'l2_model': best.get('l2_model'),
        })

    return messages

def mark_read(conv_id, uid):
    c = get_db()
    c.execute("UPDATE messages SET is_read=1 WHERE conv_id=? AND sender_id!=? AND is_read=0", (conv_id, uid))
    c.commit(); c.close()

def get_unread_senders(conv_id, uid):
    c = get_db()
    rows = c.execute(
        "SELECT DISTINCT sender_id FROM messages WHERE conv_id=? AND sender_id!=? AND is_read=0",
        (conv_id, uid)
    ).fetchall()
    c.close()
    return [row['sender_id'] for row in rows]

# ─── Analysis ─────────────────────────────────────────────
def save_analysis(msg_id, d):
    c = get_db()
    cur = c.execute("""INSERT INTO url_analyses
        (msg_id,url,l1_label,l1_conf,l1_model,l2_label,l2_conf,l2_model,
         final_label,final_conf,final_verdict,threat_type,explanation,sandbox_json,duration_ms)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (msg_id,d.get('url'),d.get('l1_label'),d.get('l1_conf'),d.get('l1_model'),
         d.get('l2_label'),d.get('l2_conf'),d.get('l2_model'),
         d.get('final_label'),d.get('final_conf'),d.get('final_verdict'),
         d.get('threat_type'),d.get('explanation'),d.get('sandbox_json'),d.get('duration_ms')))
    c.commit(); aid=cur.lastrowid; c.close(); return aid

def log_threat(uid, url, threat_type, verdict):
    c = get_db()
    c.execute("INSERT INTO threat_log(user_id,url,threat_type,verdict) VALUES(?,?,?,?)", (uid,url,threat_type,verdict))
    c.commit(); c.close()

def get_stats(uid):
    c = get_db()
    rows = c.execute("""
        SELECT a.final_verdict, a.threat_type, COUNT(*) as cnt
        FROM url_analyses a JOIN messages m ON m.id=a.msg_id
        JOIN conversations cv ON cv.id=m.conv_id
        WHERE cv.p1=? OR cv.p2=?
        GROUP BY a.final_verdict, a.threat_type
    """, (uid,uid)).fetchall()
    all_rows = c.execute("""
        SELECT a.url, a.final_verdict, a.threat_type, a.final_conf, a.l1_label, a.l2_label,
               a.explanation, a.analyzed_at, a.l1_model, a.l2_model, a.sandbox_json, a.duration_ms,
               a.l1_conf, a.l2_conf
        FROM url_analyses a
        JOIN messages m ON m.id=a.msg_id
        JOIN conversations cv ON cv.id=m.conv_id
        WHERE cv.p1=? OR cv.p2=?
        ORDER BY a.analyzed_at DESC
        LIMIT 100
    """,(uid,uid)).fetchall()
    c.close()
    return [dict(r) for r in rows], [dict(r) for r in all_rows]
