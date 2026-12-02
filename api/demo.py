"""Demo 专用：素材下发与随机样例生成。

关键安全点：name 来自 query string，直接拼路径就是目录穿越。所以只允许
SAMPLES 白名单里的文件名，绝不接受任意路径。
"""

from __future__ import annotations

import random

from flask import Blueprint, Response, request

from tools.make_samples import SAMPLES, png, sample_seed

bp = Blueprint("demo", __name__)

_ALLOWED = {s[0]: s for s in SAMPLES}

_COLORS = [(99, 132, 178), (172, 108, 132), (86, 150, 122), (150, 120, 186), (186, 158, 98)]

_TEMPLATES = [
    ("clean", {"Software": "Adobe Lightroom 13.2"}),
    ("sd", {"parameters": "a majestic castle\nNegative prompt: deformed, blurry\n"
                          "Steps: 30, Sampler: DPM++ 2M Karras, CFG scale: 7, Seed: {seed}, "
                          "Model: v1-5-pruned-emaonly"}),
    ("gb", {"AIGC": '{{"AIGC":"1","Provider":"某AIGC平台","Label":"1",'
                    '"ProduceID":"img-{seed}","ContentProducer":"uid-{seed}"}}'}),
    ("c2pa", {"c2pa": 'jumbf manifest assertion digitalSourceType='
                      '"http://cv.iptc.org/newscodes/digitalSource/trainedAlgorithmicMedia"'}),
    ("ps", {"Software": "Adobe Photoshop 25.0"}),
]


@bp.get("/api/v1/demo/sample")
def sample():
    name = (request.args.get("name") or "").strip()
    if name:
        if name not in _ALLOWED:  # 白名单，杜绝 ../ 之类穿越
            return Response("unknown sample", status=404, mimetype="text/plain")
        n, w, h, rgb, texts, _ = _ALLOWED[name]
        body = png(w, h, rgb, texts, seed=sample_seed(n))
        kind = n
    else:
        kind, tmpl = random.choice(_TEMPLATES)
        seed = str(random.randint(1, 2 ** 31))
        texts = {k: v.replace("{seed}", seed) for k, v in tmpl.items()}
        body = png(480, 640, random.choice(_COLORS), texts, seed=random.randint(1, 9999))

    resp = Response(body, mimetype="image/png")
    resp.headers["X-Sample-Kind"] = kind
    resp.headers["X-Sample-Name"] = name or f"random_{kind}.png"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@bp.get("/api/v1/demo/screenshot")
def screenshot_sample():
    """下发"从某张原图上截屏"得到的衍生图，用来演示截图场景。
    先调 /api/v1/demo/source 拿到原图并入库，再调这里，才能形成溯源闭环。"""
    src = (request.args.get("from") or "04_c2pa_ai_source.png").strip()
    if src not in _ALLOWED:
        return Response("unknown source", status=404, mimetype="text/plain")

    from tools.make_screenshot_samples import screenshot as make_shot
    n, w, h, rgb, texts, _ = _ALLOWED[src]
    shot = make_shot(png(w, h, rgb, texts, seed=sample_seed(n)))

    resp = Response(shot, mimetype="image/jpeg")
    resp.headers["X-Sample-Kind"] = "screenshot"
    resp.headers["X-Sample-Name"] = f"screen_of_{src}"
    resp.headers["Cache-Control"] = "no-store"
    return resp
