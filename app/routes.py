import os, hashlib, secrets, logging, json
from urllib.parse import urlparse
from flask import (Blueprint, request, jsonify, session, render_template,
                   redirect, url_for, send_from_directory, abort, Response)
from werkzeug.utils import secure_filename
from config import Config

log = logging.getLogger('securechat.routes')
bp  = Blueprint('main', __name__)
COLORS = ['#00a884','#7c3aed','#db2777','#d97706','#059669','#2563eb','#dc2626','#9333ea']

def _upload_url(stored_name):
    return url_for('main.uploaded_file', filename=stored_name)

def _html_with_base(html, base_url):
    base_tag = f'<base href="{base_url}" target="_self">'
    lower = html.lower()
    head_idx = lower.find('<head')
    if head_idx >= 0:
        insert_at = lower.find('>', head_idx)
        if insert_at >= 0:
            return html[:insert_at + 1] + base_tag + html[insert_at + 1:]
    body = "<html><head>" + base_tag + "</head><body>" + html + "</body></html>"
    return body

def _hash(pw):
    s = secrets.token_hex(16)
    h = hashlib.sha256((s+pw).encode()).hexdigest()
    return f"{s}:{h}"

def _verify(pw, stored):
    try:
        s,h = stored.split(':',1)
        return hashlib.sha256((s+pw).encode()).hexdigest() == h
    except: return False

def need_login(f):
    from functools import wraps
    @wraps(f)
    def d(*a,**k):
        if 'uid' not in session:
            return (jsonify({'error':'Unauthorized'}),401) if request.is_json else redirect(url_for('main.login'))
        return f(*a,**k)
    return d

# ─── Pages ────────────────────────────────────────────────
@bp.route('/')
def index(): return redirect(url_for('main.chat') if 'uid' in session else url_for('main.login'))

@bp.route('/chat')
@need_login
def chat():
    from app.database import get_user
    return render_template('chat.html', me=get_user(user_id=session['uid']))

@bp.route('/uploads/<path:filename>')
@need_login
def uploaded_file(filename):
    return send_from_directory(Config.UPLOAD_FOLDER, filename)

@bp.route('/dashboard')
@need_login
def dashboard():
    from app.database import get_user, get_stats
    me = get_user(user_id=session['uid'])
    stats, logs = get_stats(session['uid'])
    for log_row in logs:
        analysis = {}
        try:
            analysis = json.loads(log_row.get('sandbox_json') or '{}')
        except Exception:
            analysis = {}
        features = analysis.get('features') or {}
        sandbox = analysis.get('sandbox') or {}
        reasons = analysis.get('reasons') or []
        log_row['analysis_log_lines'] = [
            f"Layer 1: {(log_row.get('l1_label') or 'unknown').upper()} ({(log_row.get('l1_conf') or 0) * 100:.1f}%)",
            f"Layer 2: {(log_row.get('l2_label') or 'SKIPPED').upper()}" + (
                f" ({(log_row.get('l2_conf') or 0) * 100:.1f}%)" if log_row.get('l2_label') else ""
            ),
            f"Redirect count: {features.get('redirect_count', features.get('num_redirects', 0))}",
            f"Response time: {features.get('response_time', 0)} sec",
            f"URL length: {features.get('url_length', 0)}",
            f"Subdomain count: {features.get('subdomain_count', features.get('num_subdomains', 0))}",
            f"Protocol: {features.get('protocol_type', 'unknown')}",
            f"IP address usage: {'Yes' if features.get('ip_address_usage') or features.get('has_ip_address') else 'No'}",
        ]
        chain = sandbox.get('chain') or features.get('redirect_chain') or []
        log_row['redirect_chain_text'] = "\n".join(chain) if chain else "No redirects"
        log_row['reason_lines'] = reasons
    total = sum(x['cnt'] for x in stats)
    safe_n = sum(x['cnt'] for x in stats if x['final_verdict'] == 'safe')
    susp_n = sum(x['cnt'] for x in stats if x['final_verdict'] == 'suspicious')
    mal_n  = sum(x['cnt'] for x in stats if x['final_verdict'] == 'malicious')
    counts = {'total': total, 'safe': safe_n, 'suspicious': susp_n, 'malicious': mal_n}
    return render_template('dashboard.html', me=me, stats=stats, logs=logs, counts=counts)

# ─── Auth ─────────────────────────────────────────────────
@bp.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'GET':
        return redirect('/chat') if 'uid' in session else render_template('login.html')
    d = request.get_json() or request.form
    username = (d.get('username') or '').strip().lower()
    password = d.get('password','')
    if not username or not password:
        return jsonify({'error':'Fill all fields'}), 400
    from app.database import get_user, set_online
    u = get_user(username=username)
    if not u or not _verify(password, u['password_hash']):
        return jsonify({'error':'Invalid username or password'}), 401
    session.clear(); session['uid'] = u['id']; session['uname'] = u['username']
    set_online(u['id'], True)
    return jsonify({'ok': True, 'redirect': '/chat'})

@bp.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'GET': return render_template('register.html')
    d = request.get_json() or request.form
    username = (d.get('username') or '').strip().lower()
    display  = (d.get('display_name') or username.capitalize()).strip()
    password = d.get('password','')
    if len(username) < 3: return jsonify({'error':'Username min 3 chars'}),400
    if len(password) < 6: return jsonify({'error':'Password min 6 chars'}),400
    import random
    from app.database import create_user
    ok = create_user(username, display, _hash(password), random.choice(COLORS))
    if not ok: return jsonify({'error':'Username already taken'}),409
    return jsonify({'ok':True,'redirect':'/login'})

@bp.route('/logout')
def logout():
    if 'uid' in session:
        from app.database import set_online; set_online(session['uid'], False)
    session.clear(); return redirect('/login')

# ─── API ─────────────────────────────────────────────────
@bp.route('/api/me')
@need_login
def me():
    from app.database import get_user
    u = get_user(user_id=session['uid']); u.pop('password_hash',None)
    return jsonify(u)

@bp.route('/api/users')
@need_login
def users():
    from app.database import all_users_except
    return jsonify(all_users_except(session['uid']))

@bp.route('/api/convs')
@need_login
def convs():
    from app.database import get_convs_for
    return jsonify(get_convs_for(session['uid']))

@bp.route('/api/convs/<int:cid>/msgs')
@need_login
def msgs(cid):
    from app.database import get_msgs, mark_read
    mark_read(cid, session['uid'])
    rows = get_msgs(cid)
    for row in rows:
        row['uid'] = row.get('sender_id')
        row['text'] = row.get('content', '')
        row['type'] = row.get('msg_type', 'text')
        row['read'] = bool(row.get('is_read'))
        row['scanning'] = bool(row.get('final_verdict'))
        if row.get('file_name') and not row.get('file_url'):
            row['file_url'] = _upload_url(row['file_name'])
    return jsonify(rows)

@bp.route('/api/analyze', methods=['POST'])
@need_login
def analyze():
    url = (request.get_json() or {}).get('url','').strip()
    if not url: return jsonify({'error':'URL required'}),400
    from app.analysis.url_analyzer import analyze_url
    r = analyze_url(url); r.pop('sandbox_json',None)
    return jsonify(r)

@bp.route('/api/upload', methods=['POST'])
@need_login
def upload():
    f = request.files.get('file')
    if not f or not f.filename: return jsonify({'error':'No file'}),400
    ext = os.path.splitext(f.filename)[1].lower().lstrip('.')
    if ext not in Config.ALLOWED_EXTENSIONS: return jsonify({'error':f'Unsupported .{ext}'}),400
    original_name = secure_filename(f.filename)
    stem, suffix = os.path.splitext(original_name)
    stored_name = secure_filename(f"{stem}_{secrets.token_hex(8)}{suffix}")
    path = os.path.join(Config.UPLOAD_FOLDER, stored_name)
    f.save(path)
    result = {
        'filename': f.filename,
        'stored_name': stored_name,
        'file_url': _upload_url(stored_name),
        'message_type': 'image' if ext in ('png','jpg','jpeg','gif','bmp','webp') else 'file',
        'urls':[],
        'analyses':[],
        'qr_urls':[]
    }
    if ext in ('png','jpg','jpeg','gif','bmp','webp'):
        from app.analysis.parsers import decode_qr
        qr = decode_qr(path); result['qr']=qr; urls=qr.get('urls',[])
        result['qr_urls']=urls
    else:
        from app.analysis.parsers import parse_doc
        pd_r = parse_doc(path); result['parsed']={'ok':pd_r['ok'],'preview':pd_r.get('preview','')}
        urls = pd_r.get('urls',[])
    result['urls']=urls
    from app.analysis.url_analyzer import analyze_url
    for u in urls[:10]:
        try:
            ar=analyze_url(u); ar.pop('sandbox_json',None)
            result['analyses'].append(ar)
        except Exception as e: result['analyses'].append({'url':u,'error':str(e)})
    return jsonify(result)

@bp.route('/sandbox/view')
@need_login
def sandbox_view():
    target = (request.args.get('url') or '').strip()
    if not target:
        abort(400)
    parsed = urlparse(target)
    if parsed.scheme not in ('http', 'https') or not parsed.netloc:
        abort(400)

    import requests
    try:
        resp = requests.get(
            target,
            headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                'Accept': 'text/html,application/xhtml+xml,*/*'
            },
            timeout=Config.SANDBOX_TIMEOUT,
            allow_redirects=True,
            verify=False,
            stream=True,
        )
    except requests.RequestException as ex:
        return Response(f"<html><body><h3>Sandbox load failed</h3><p>{ex}</p></body></html>", mimetype='text/html')

    content_type = resp.headers.get('Content-Type', 'text/plain')
    body = resp.content
    headers = {'X-Frame-Options': 'SAMEORIGIN'}
    if 'text/html' in content_type.lower():
        html = resp.text
        html = _html_with_base(html, resp.url)
        return Response(html, mimetype='text/html', headers=headers)
    return Response(body, content_type=content_type, headers=headers)

@bp.route('/api/stats')
@need_login
def stats():
    from app.database import get_stats
    s, logs = get_stats(session['uid'])
    return jsonify({'summary':s,'logs':logs})

@bp.route('/api/model-status')
@need_login
def model_status():
    from app.analysis.model_loader import get_l1, get_l2
    l1 = get_l1(); l2 = get_l2()
    return jsonify({'l1': l1.mode, 'l2': l2.mode})
