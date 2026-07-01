"""
Socket.IO handlers for real-time chat delivery, presence, and scan updates.
"""
import logging
from datetime import datetime

from flask import current_app, request, session, url_for
from flask_socketio import emit, join_room

from app import socketio

log = logging.getLogger("securechat.sockets")

_sid_uid = {}
_uid_sids = {}


def _serialize_message(mid, cid, uid, user, content, msg_type, urls, file_name=None, file_url=None):
    return {
        "id": mid,
        "cid": int(cid),
        "uid": uid,
        "display_name": user["display_name"],
        "avatar_color": user["avatar_color"],
        "text": content,
        "type": msg_type,
        "file_name": file_name,
        "file_url": file_url,
        "ts": datetime.utcnow().isoformat(),
        "is_read": False,
        "read": False,
        "scanning": bool(urls),
        "urls": urls,
        "verdict": None,
        "threat": None,
    }


@socketio.on("connect")
def on_connect():
    uid = session.get("uid")
    if not uid:
        return False

    sid = request.sid
    _sid_uid[sid] = uid
    _uid_sids.setdefault(uid, set()).add(sid)

    join_room(f"u{uid}")

    try:
        from app.database import get_convs_for

        convs = get_convs_for(uid)
        for conv in convs:
            join_room(f"c{conv['id']}")
        log.info("[WS] user %s connected, joined %s conversations", uid, len(convs))
    except Exception as ex:
        log.exception("[WS] auto-join failed: %s", ex)

    from app.database import set_online

    set_online(uid, True)
    emit("status", {"uid": uid, "online": True}, broadcast=True)


@socketio.on("disconnect")
def on_disconnect():
    sid = request.sid
    uid = _sid_uid.pop(sid, None)
    if not uid:
        log.info("[WS] disconnected %s", sid)
        return

    sids = _uid_sids.get(uid, set())
    sids.discard(sid)
    if not sids:
        _uid_sids.pop(uid, None)
        from app.database import set_online

        set_online(uid, False)
        emit("status", {"uid": uid, "online": False}, broadcast=True)
    log.info("[WS] disconnected %s", sid)


@socketio.on("open_chat")
def on_open_chat(data):
    uid = session.get("uid")
    other = data.get("other")
    if not uid or not other:
        return

    from app.database import get_or_create_conv

    try:
        cid = get_or_create_conv(uid, int(other))
    except ValueError:
        emit("err", {"msg": "Invalid conversation target"})
        return
    join_room(f"c{cid}")

    other_sids = _uid_sids.get(int(other), set())
    for other_sid in list(other_sids):
        try:
            socketio.server.enter_room(other_sid, f"c{cid}")
        except Exception:
            log.debug("[WS] failed entering sid %s into room c%s", other_sid, cid)

    emit("chat_ready", {"cid": cid, "other": other})
    socketio.emit("conv_refresh", {"cid": cid}, room=f"u{uid}")
    socketio.emit("conv_refresh", {"cid": cid}, room=f"u{int(other)}")


@socketio.on("join")
def on_join(data):
    cid = data.get("cid")
    if cid:
        join_room(f"c{cid}")


@socketio.on("mark_read")
def on_mark_read(data):
    uid = session.get("uid")
    cid = data.get("cid")
    if not uid or not cid:
        return

    from app.database import get_conv_participants, get_unread_senders, mark_read

    cid = int(cid)
    unread_senders = get_unread_senders(cid, uid)
    mark_read(cid, uid)
    emit("read_receipt", {"cid": cid, "reader_id": uid}, room=f"c{cid}", include_self=False)

    p1, p2 = get_conv_participants(cid)
    for target_uid in {p1, p2, *unread_senders}:
        if target_uid:
            socketio.emit("conv_refresh", {"cid": cid}, room=f"u{target_uid}")


@socketio.on("msg")
def on_msg(data):
    uid = session.get("uid")
    if not uid:
        emit("err", {"msg": "Not authenticated"})
        return

    cid = data.get("cid")
    content = (data.get("text") or "").strip()
    msg_type = data.get("type", "text")
    file_name = data.get("file_name")
    file_url = url_for("main.uploaded_file", filename=file_name) if file_name else None

    if not cid or (not content and not file_name):
        emit("err", {"msg": "Missing cid or message content"})
        return

    from app.analysis.url_analyzer import extract_urls
    from app.database import get_conv_participants, get_user, save_msg

    cid = int(cid)
    urls = extract_urls(content)
    mid = save_msg(cid, uid, content, msg_type, file_name=file_name, file_url=file_url)
    user = get_user(user_id=uid)
    payload = _serialize_message(mid, cid, uid, user, content, msg_type, urls, file_name=file_name, file_url=file_url)

    socketio.emit("msg", payload, room=f"c{cid}")

    p1, p2 = get_conv_participants(cid)
    for target_uid in {p1, p2}:
        if target_uid:
            socketio.emit("conv_refresh", {"cid": cid}, room=f"u{target_uid}")

    if urls:
        app = current_app._get_current_object()
        socketio.start_background_task(_analyze_task, app, mid, urls, cid, uid)


def _analyze_task(app, mid, urls, cid, uid):
    with app.app_context():
        from app.analysis.url_analyzer import analyze_url
        from app.database import log_threat, save_analysis

        worst = "safe"
        order = {"safe": 0, "suspicious": 1, "malicious": 2}
        results = []

        for url in urls:
            try:
                def progress(stage, message):
                    socketio.emit(
                        "scan_progress",
                        {"mid": mid, "url": url, "stage": stage, "message": message},
                        room=f"c{cid}",
                    )

                result = analyze_url(url, progress_callback=progress)
                save_analysis(mid, {
                    "url": url,
                    "l1_label": result["l1_label"],
                    "l1_conf": result["l1_conf"],
                    "l1_model": result["l1_model"],
                    "l2_label": result["l2_label"],
                    "l2_conf": result["l2_conf"],
                    "l2_model": result["l2_model"],
                    "final_label": result["final_label"],
                    "final_conf": result["final_conf"],
                    "final_verdict": result["final_verdict"],
                    "threat_type": result["threat_type"],
                    "explanation": result["explanation"],
                    "sandbox_json": result["sandbox_json"],
                    "duration_ms": result["duration_ms"],
                })
                if result["threat_type"]:
                    log_threat(uid, url, result["threat_type"], result["final_verdict"])

                verdict = result["final_verdict"]
                if order.get(verdict, 0) > order.get(worst, 0):
                    worst = verdict

                results.append({
                    "url": url,
                    "verdict": verdict,
                    "threat": result["threat_type"],
                    "conf": result["final_conf"],
                    "l1": result["l1_label"],
                    "l1_model": result["l1_model"],
                    "l2": result["l2_label"],
                    "l2_model": result["l2_model"],
                    "expl": result["explanation"],
                    "status": "Final classification ready",
                    "ms": result["duration_ms"],
                })
            except Exception as ex:
                log.exception("[TASK] %s failed: %s", url, ex)
                results.append({
                    "url": url,
                    "verdict": "error",
                    "threat": None,
                    "status": "Scan failed",
                    "expl": str(ex),
                })

        socketio.emit("scan_done", {"mid": mid, "results": results, "worst": worst}, room=f"c{cid}")
        log.info("[TASK] msg %s analyzed %s URLs => %s", mid, len(urls), worst)


@socketio.on("typing")
def on_typing(data):
    uid = session.get("uid")
    cid = data.get("cid")
    if uid and cid:
        emit("typing", {"uid": uid}, room=f"c{cid}", include_self=False)


@socketio.on("stop_typing")
def on_stop_typing(data):
    uid = session.get("uid")
    cid = data.get("cid")
    if uid and cid:
        emit("stop_typing", {"uid": uid}, room=f"c{cid}", include_self=False)
