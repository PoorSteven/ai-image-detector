"""对外接口。

POST /api/v1/detect      multipart 字段 file，或裸二进制 + Content-Type: image/*
POST /api/v1/detect/batch multipart 字段 files（最多 10 张）
GET  /api/v1/record/<sha>  取已存档的结论（申诉、复核用）
GET  /api/v1/stats        汇总
GET  /api/v1/health       探针健康度（缺库/未配置一眼可见）
GET  /                     demo 页面

不接受 URL 入参：服务端主动下载外链是 SSRF 面，让调用方自己取字节更干净。
"""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, render_template, request

import config
import store.db as db
from core.judge import analyze
bp = Blueprint("api", __name__)


def _auth_failed() -> bool:
    if not config.API_TOKEN:
        return False  # 未配置 = 本地调试模式
    return request.headers.get("X-Api-Token") != config.API_TOKEN


def _pick_input():
    """返回 (bytes, mime)。multipart 与裸 body 都支持。"""
    f = request.files.get("file")
    if f is not None:
        return f.read(config.MAX_BYTES + 1), (f.mimetype or "").lower()
    return request.get_data(cache=False), (request.mimetype or "").split(";")[0].lower()


def _validate(data: bytes, mime: str):
    if not data:
        return jsonify({"error": "empty_body"}), 400
    if len(data) > config.MAX_BYTES:
        return jsonify({"error": "file_too_large", "max_bytes": config.MAX_BYTES}), 413
    if mime not in config.ALLOWED_MIME:
        return jsonify({"error": "unsupported_media_type", "mime": mime,
                        "allowed": sorted(config.ALLOWED_MIME)}), 415
    return None


@bp.post("/api/v1/detect")
def detect():
    if _auth_failed():
        return jsonify({"error": "unauthorized"}), 401
    data, mime = _pick_input()
    bad = _validate(data, mime)
    if bad:
        return bad

    try:
        import hashlib
        sha = hashlib.sha256(data).hexdigest()
        lib_now = db.library_version()
        if not request.args.get("force"):
            cached = db.get_by_sha(sha)
            # 缓存只能复用"图库没变"时的结论。图库一变，同源溯源结果就可能不同：
            # 库为空时判 18 分的截图，补建原图后本应继承 AI_CONFIRMED。
            # 只按 sha 命中就返回，等于把这个临时状态永久钉死，先收图后建库的业务直接失效。
            if cached and cached.get("library_version") == lib_now:
                return jsonify(cached)
        result = analyze(data, mime, db.candidates())
        result["cached"] = False
        result["library_version"] = lib_now
        db.save(result)
        return jsonify(result)
    except Exception as e:  # 识别失败不能把上传流程拖死
        current_app.logger.exception("detect failed")
        return jsonify({"error": "analysis_failed", "detail": type(e).__name__}), 500


@bp.post("/api/v1/detect/batch")
def detect_batch():
    if _auth_failed():
        return jsonify({"error": "unauthorized"}), 401
    files = request.files.getlist("files")
    if not files:
        return jsonify({"error": "no_files"}), 400
    if len(files) > 10:
        return jsonify({"error": "too_many_files", "max": 10}), 413

    out = []
    for f in files:
        data = f.read(config.MAX_BYTES + 1)
        mime = (f.mimetype or "").lower()
        item = {"filename": f.filename}
        bad = _validate(data, mime)
        if bad:
            body, code = bad
            item.update(body.get_json())
            item["ok"] = False
        else:
            try:
                r = analyze(data, mime, db.candidates())
                r["cached"] = False
                r["library_version"] = db.library_version()
                db.save(r)
                item.update({"ok": True, "verdict": r["verdict"], "verdict_cn": r["verdict_cn"],
                             "confidence": r["confidence"], "score": r["score"],
                             "label_stripped": r["label_stripped"],
                             "label_stripped_by_edit": r["label_stripped_by_edit"],
                             "derived": r["derived"],
                             "source_hit": r["source_hit"],
                             "sha256": r["sha256"],
                             "top_evidence": [e["code"] for e in r["evidence"][:3]]})
            except Exception as e:
                item.update({"ok": False, "error": "analysis_failed",
                             "detail": type(e).__name__})
        out.append(item)
    return jsonify({"total": len(out), "items": out})


@bp.get("/api/v1/record/<sha>")
def record(sha: str):
    if _auth_failed():
        return jsonify({"error": "unauthorized"}), 401
    r = db.get_by_sha(sha)
    return jsonify(r) if r else (jsonify({"error": "not_found"}), 404)


@bp.get("/api/v1/stats")
def stats():
    if _auth_failed():
        return jsonify({"error": "unauthorized"}), 401
    return jsonify({**db.stats(), "recent": db.recent()})


@bp.get("/api/v1/health")
def health():
    """降级可见是这套系统的底线：缺哪层就明说，不许假装正常。"""
    caps = {"bytes_probe": True, "exif_probe": False, "c2pa_probe": False,
            "classifier": False, "phash_probe": False, "forensics": False}
    try:
        import PIL  # noqa: F401
        caps["exif_probe"] = True
        caps["forensics"] = True
    except ImportError:
        pass
    try:
        import c2pa  # noqa: F401
        caps["c2pa_probe"] = True
    except ImportError:
        pass
    try:
        import numpy  # noqa: F401
        from PIL import Image  # noqa: F401
        caps["phash_probe"] = True
    except ImportError:
        pass
    caps["classifier"] = bool(config.SIGHTENGINE_USER and config.SIGHTENGINE_SECRET)
    return jsonify({
        "ok": caps["bytes_probe"],
        "probes": caps,
        "auth_enabled": bool(config.API_TOKEN),
        "max_bytes": config.MAX_BYTES,
        "thresholds": {"confirm": config.CONFIRM_SCORE, "suspect": config.SUSPECT_SCORE,
                       "classifier_cap": config.CLASSIFIER_WEIGHT_CAP,
                       "phash_match": config.PHASH_MATCH, "phash_near": config.PHASH_NEAR},
        "library_size": len(db.candidates()),
        "records": db.stats()["total"],
        "hints": [k for k, v in caps.items() if not v],
    })


@bp.post("/api/v1/library")
def library_add():
    """把已知来源的图入库，供日后截图溯源使用。

    场景：平台已确认某张图是 AI 生成（或已确认某张图是画师原创），
    把它喂进来一次，之后所有从它截出来的副本都能被认出来。
    这是解决截图的**前提动作**——不建库，同源比对永远是空转。
    """
    if _auth_failed():
        return jsonify({"error": "unauthorized"}), 401
    f = request.files.get("file")
    if f is None:
        return jsonify({"error": "no_file"}), 400
    data = f.read(config.MAX_BYTES + 1)
    mime = (f.mimetype or "").lower()
    bad = _validate(data, mime)
    if bad:
        return bad
    r = analyze(data, mime, db.candidates())
    # 入库动作会改变图库，记下改动前的版本：此后若有人拿这张原图再查，
    # 版本对不上就会重算，而不是命中一条"当时库里还没有它"的旧缓存。
    r["library_version"] = db.library_version()
    db.save(r)
    return jsonify({"ok": True, "sha256": r["sha256"], "verdict": r["verdict"],
                    "derived": r["derived"],
                    # 衍生件不能当原图，必须当场说清楚，否则用户以为入库成功、溯源永远对不上
                    "usable_as_source": not r["derived"],
                    "fingerprint": r["fingerprint"], "library_size": len(db.candidates())})


@bp.get("/")
def index():
    return render_template("index.html")
