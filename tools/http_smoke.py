"""真实 HTTP 冒烟：起服务后跑一遍，验证五张样例的线上结论。

    python tools/http_smoke.py [base_url]

不依赖 curl / requests，只用标准库 multipart 编码。
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

EXPECT = {
    "01_clean_photo.png": "NO_AI_EVIDENCE",
    "02_sd_webui.png": "AI_SUSPECTED",
    "03_gb_aigc_label.png": "AI_CONFIRMED",
    "04_c2pa_ai_source.png": "AI_CONFIRMED",
    "05_editor_only.png": "NO_AI_EVIDENCE",
}


def post_multipart(url: str, field: str, filename: str, data: bytes, mime="image/png",
                   token: str = "") -> dict:
    boundary = "----smoke"
    body = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"; '
        f'filename="{filename}"\r\nContent-Type: {mime}\r\n\r\n'
    ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
    req = urllib.request.Request(url, data=body, headers={
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        **({"X-Api-Token": token} if token else {}),
    })
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())


def post_json(url: str, field: str, filename: str, data: bytes, mime="image/png") -> dict:
    return post_multipart(url, field, filename, data, mime=mime)


def get_json(url: str, token: str = "") -> dict:
    req = urllib.request.Request(url, headers={"X-Api-Token": token} if token else {})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())


def main() -> int:
    ok = fail = 0

    def tally(hit: bool, line: str):
        nonlocal ok, fail
        ok, fail = (ok + 1, fail) if hit else (ok, fail + 1)
        print(f"  {'PASS' if hit else 'FAIL'}  {line}")

    # 先验服务自身状态：探针降级或库不可写时，后面的结论断言全是误导
    health = get_json(f"{BASE}/api/v1/health")
    tally(health.get("ok") is True, f"健康检查 ok={health.get('ok')} "
          f"探针={health.get('probes')} 库={health.get('library_size')}")

    for name, want in EXPECT.items():
        path = os.path.join(ROOT, "samples", name)
        with open(path, "rb") as f:
            data = f.read()
        # 必须带 force：冒烟要验的是"当前代码算出来的结论"，
        # 不是"上一次运行留下的缓存"。不带 force 时，库里已有这张图就直接
        # 返回旧结论，改了算法也测不出来，冒烟等于空转。
        got = post_multipart(f"{BASE}/api/v1/detect?force=1", "file", name, data)
        tally(got["verdict"] == want,
              f"{name:26} {got['verdict']:16} score={got['score']:>3} "
              f"stripped={got['label_stripped']}  {[e['code'] for e in got['evidence']][:3]}")
        if got["verdict"] != want:
            print(f"        期望 {want}")

    # 二次上传应命中缓存（同 sha256）
    with open(os.path.join(ROOT, "samples", "03_gb_aigc_label.png"), "rb") as f:
        again = post_multipart(f"{BASE}/api/v1/detect", "file", "gb.png", f.read())
    tally(again.get("cached") is True, f"同图二次上传 → 缓存 cached={again.get('cached')}")

    # --- 截图链路：原图入库 → 截图溯源 ---
    shot_dir = os.path.join(ROOT, "samples", "screenshot")
    with open(os.path.join(ROOT, "samples", "04_c2pa_ai_source.png"), "rb") as f:
        lib = post_json(f"{BASE}/api/v1/library", "file", "src.png", f.read())
    tally(lib.get("ok") is True and lib["verdict"] == "AI_CONFIRMED",
          f"原图入库 library_size={lib.get('library_size')} verdict={lib.get('verdict')}")

    with open(os.path.join(shot_dir, "10_screen_of_c2pa.jpg"), "rb") as f:
        # force 是必须的：这张截图在上一次运行里已经判过一遍（那时库里没原图），
        # 不加 force 会命中那条旧缓存，永远测不出溯源是否生效。
        shot = post_multipart(f"{BASE}/api/v1/detect?force=1", "file", "shot.jpg", f.read(),
                              mime="image/jpeg")
    tally(shot["verdict"] == "AI_CONFIRMED" and shot["derived"],
          f"截图溯源 → {shot['verdict']} score={shot['score']} "
          f"kind={shot['derived_kind']} dist={(shot['source_hit'] or {}).get('distance')}")

    print(f"\n结果: {ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
