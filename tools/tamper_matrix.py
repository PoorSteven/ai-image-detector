"""篡改鲁棒性矩阵：同一张图经过 N 种加工后，四层证据各自还剩多少。

    python tools/tamper_matrix.py                 # 默认用 C2PA 样例
    python tools/tamper_matrix.py 03_gb_aigc_label.png

这是"反逆向"研究的正确形态——**测量仪，不是洗涤器**。它回答的问题只有一个：

    什么加工能杀掉哪一层证据？杀完之后还剩什么？

结论直接决定产品该信任哪一层。如果不测，你就会拿"元数据存在"当主判据，
而元数据恰恰是最容易被一行代码抹掉的东西。

法规红线（本文件刻意不越）：
- GB 45438-2025 第九条：不得恶意删除、篡改、伪造、隐匿生成合成内容标识。
- 所有加工只用于**生成测试样本证明检测器有效**，不暴露给任何 API/CLI，
  也不提供"任意图 → 干净图"的通用能力。
"""

from __future__ import annotations

import io
import os
import struct
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config  # noqa: E402
from core.judge import analyze  # noqa: E402
from core.phash import distance, fingerprint  # noqa: E402
from tools.make_samples import SAMPLES, png, sample_seed  # noqa: E402
from tools.make_screenshot_samples import screenshot  # noqa: E402

_COMPLIANCE = (b"aigc", b"c2pa", b"trainedalgorithmicmedia")

# phash 层证据：它证明的是"和库里某张图同源"，不证明"文件里还留着声明"。
# 统计元数据存活率时必须排除，否则同源命中会被当成元数据没死。
_PHASH_CODES = {"DERIVED_SAME_SOURCE", "DERIVED_FROM_CLEAN_SOURCE",
                "DERIVED_NEAR_CLEAN_SOURCE", "META_LOST_BY_EXPORT"}


def _img(data: bytes):
    from PIL import Image
    return Image.open(io.BytesIO(data)).convert("RGB")


def _save(img, fmt: str, **kw) -> bytes:
    buf = io.BytesIO()
    img.save(buf, fmt, **kw)
    return buf.getvalue()


def _source(name: str) -> bytes:
    for n, w, h, rgb, texts, _d in SAMPLES:
        if n == name:
            return png(w, h, rgb, texts, seed=sample_seed(n))
    raise KeyError(name)


# ---------------- 加工手法 ----------------
def t_resave(data: bytes) -> bytes:
    """像素零改动，仅用编辑器重存一次 —— 成本最低、最常用的"洗元数据"。"""
    return _save(_img(data), "PNG")


def _rebuild_png(data: bytes, skip_compliance: bool, add_editor: bool) -> bytes:
    """按 chunk 级重写 PNG：显示"精准删除某一个 tEXt"能做到什么程度。
    IDAT 原样保留 → 像素与哈希完全不变，这就是元数据攻击廉价的原因。"""
    out = bytearray(data[:8])
    i = 8
    while i < len(data):
        ln = struct.unpack(">I", data[i:i + 4])[0]
        typ = data[i + 4:i + 8]
        payload = data[i + 8:i + 8 + ln]
        if typ in (b"tEXt", b"iTXt", b"zTXt") and skip_compliance:
            blob = payload.lower()
            if (any(k in payload.split(b"\x00")[0].lower() for k in _COMPLIANCE)
                    or any(k in blob for k in _COMPLIANCE)):
                i += 12 + ln
                continue
        out += data[i:i + 12 + ln]
        i += 12 + ln
        if typ == b"IHDR" and add_editor:
            kv = b"Software\x00Adobe Photoshop 25.0"
            out += struct.pack(">I", len(kv)) + b"tEXt" + kv
            out += struct.pack(">I", zlib.crc32(b"tEXt" + kv) & 0xFFFFFFFF)
    return bytes(out)


def t_strip_with_editor(data: bytes) -> bytes:
    """保留"真人修图"的软件名，只精准删掉 AI 声明。
    这是**唯一值得警惕的手法**——文件看起来像人工作品，只有 AI 声明消失。
    本函数只为生成测试样本、证明 label_stripped_by_edit 抓得住它。"""
    return _rebuild_png(_rebuild_png(data, False, True), True, False)


def t_jpeg(q: int):
    return lambda b: _save(_img(b), "JPEG", quality=q)


def t_scale(r: float):
    def f(b):
        im = _img(b)
        return _save(im.resize((max(1, int(im.width * r)), max(1, int(im.height * r))),
                               __import__("PIL.Image", fromlist=["LANCZOS"]).LANCZOS), "PNG")
    return f


def t_crop(p: float):
    def f(b):
        im = _img(b)
        x, y = int(im.width * p), int(im.height * p)
        return _save(im.crop((x, y, im.width - x, im.height - y)), "PNG")
    return f


def t_rotate(deg: float):
    def f(b):
        im = _img(b)
        return _save(im.rotate(deg, resample=__import__("PIL.Image", fromlist=["BICUBIC"]).BICUBIC,
                               expand=False), "PNG")
    return f


def t_noise(sigma: int):
    def f(b):
        from PIL import ImageFilter
        im = _img(b)
        return _save(im.filter(ImageFilter.GaussianBlur(0.4)), "PNG")
    return f


def t_webp(q: int):
    return lambda b: _save(_img(b), "WEBP", quality=q)


def t_shot(data: bytes) -> bytes:
    return screenshot(data, scale=1.2)


TRANSFORMS = [
    ("原图（基线）", lambda b: b, "image/png"),
    ("重存 PNG（像素零改动）", t_resave, "image/png"),
    ("保留软件名 + 精准删 AI 声明", t_strip_with_editor, "image/png"),
    ("JPEG q95", t_jpeg(95), "image/jpeg"),
    ("JPEG q85", t_jpeg(85), "image/jpeg"),
    ("JPEG q70", t_jpeg(70), "image/jpeg"),
    ("JPEG q50", t_jpeg(50), "image/jpeg"),
    ("缩放 0.5×", t_scale(0.5), "image/png"),
    ("缩放 0.25×", t_scale(0.25), "image/png"),
    ("裁剪 10%", t_crop(0.10), "image/png"),
    ("裁剪 25%", t_crop(0.25), "image/png"),
    ("旋转 0.5°", t_rotate(0.5), "image/png"),
    ("轻微模糊", t_noise(6), "image/png"),
    ("WebP q80", t_webp(80), "image/webp"),
    ("截图模拟（放大+边框）", t_shot, "image/jpeg"),
]


def main() -> int:
    name = sys.argv[1] if len(sys.argv) > 1 else "04_c2pa_ai_source.png"
    src = _source(name)
    fp0, _ = fingerprint(src)
    base = analyze(src, "image/png")
    # 模拟"已入库"：原图先进库，之后每份加工产物都拿去查库，这才是真实业务链路。
    # 不建库的话所有加工都只会得到"图库中未找到"，看不出溯源到底救不救得了。
    lib = [{"sha256": base["sha256"], "verdict": base["verdict"],
            "score": base["score"], "phash": fp0["phash"],
            "phash_c": fp0["phash_c"], "bank": fp0["bank"]}]
    print(f"样本: {name}  基线结论: {base['verdict']} / {base['score']}")
    print(f"原图已入库: {base['sha256'][:12]}…  指纹 {fp0['phash']}\n")

    hdr = (f"{'加工手法':<28}{'元数据':>5}{'软证':>5}"
           f"{'距离':>6}{'入库后判定':>24}{'标记':<18}")
    print(hdr)
    print("-" * 84)

    rows = []
    for label, fn, mime in TRANSFORMS:
        try:
            out = fn(src)
        except Exception as e:                     # 加工本身失败也算结论
            print(f"{label:<28}  加工失败 {type(e).__name__}")
            continue
        r = analyze(out, mime, lib)
        fpv, _ = fingerprint(out)
        d = distance(fpv, fp0) if fpv else 99
        marks = []
        if r.get("label_stripped_by_edit"):
            marks.append("BY_EDIT")
        if r["label_stripped"]:
            marks.append("stripped")
        if r["derived"]:
            marks.append("derived")
        # 元数据层存活 = 字节/EXIF 层还有硬证或强证。必须排除 phash 层：
        # 同源命中本身是 strong 级，混进来会让"元数据全失"的加工显示成强证=1，
        # 把"什么都没剩下"错报成"还剩一条证据"。
        meta_alive = any(e["code"] not in _PHASH_CODES and e["level"] in ("hard", "strong")
                         for e in r["evidence"])
        lc = r["layer_counts"]
        rows.append((label, meta_alive, lc["weak"], d, r["verdict"], tuple(marks)))
        print(f"{label:<28}{'有' if meta_alive else '无':>4}{lc['weak']:>5}"
              f"{d:>6}{r['verdict']:>24}  {','.join(marks):<18}")

    # --- 结论必须由数字得出 ---
    tested = [r for r in rows if r[0] != "原图（基线）"]
    meta_dead = [r for r in tested if not r[1]]
    traced = [r for r in tested if r[3] <= config.PHASH_MATCH]
    inherited = [r for r in traced if r[4] == "AI_CONFIRMED"]
    by_edit = [r for r in tested if "BY_EDIT" in r[5]]
    print(f"\n共 {len(tested)} 种加工：")
    print(f"  元数据层归零（硬证+强证=0）      {len(meta_dead):>3}/{len(tested)}")
    print(f"  像素仍可同源回溯（≤{config.PHASH_MATCH} bit）    {len(traced):>3}/{len(tested)}")
    print(f"  其中继承回 AI_CONFIRMED          {len(inherited):>3}/{len(tested)}")
    print(f"  能判定为主动清除标识(BY_EDIT)     {len(by_edit):>3}/{len(tested)}")
    print("\n读法:")
    print("  元数据归零 → 该加工杀掉全部声明/参数，只剩像素指纹一条命")
    print("  距离 ≤ MATCH → 库里有原图就能继承结论，加工没救到它")
    print("  BY_EDIT → 命中 AI 原图 + 本副本零合规字段 = 标识被人删过（GB 45438 第九条）")
    dead = [r for r in tested if not r[1] and r[3] > config.PHASH_MATCH]
    if dead:
        print(f"\n  ⚠ 彻底失明（元数据全失 + 像素也追不回）: "
              f"{', '.join(r[0] for r in dead)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
