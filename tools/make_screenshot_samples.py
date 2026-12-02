"""生成"截图模拟"样例：把原图重新采样 + 加边框 + JPEG 重编码，
模拟真实截图软件的行为（元数据必然全失，像素结构保留）。

    python tools/make_screenshot_samples.py

产物在 samples/screenshot/ 下：
  10_screen_of_c2pa.jpg        → 从 C2PA 图截出来的，元数据全失
  11_screen_of_clean.jpg       → 从人工原创图截出来的（必须不许误判为 AI）
  12_screen_of_sd.jpg          → 从 SD 参数图截出来的
  13_screen_cropped.jpg        → 再裁掉四周，考验中心指纹鲁棒性
"""

from __future__ import annotations

import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PIL import Image, ImageDraw  # noqa: E402

from tools.make_samples import SAMPLES, png, sample_seed  # noqa: E402


def _source(name: str) -> bytes:
    """必须与 samples/ 盘上文件和 demo 路由下发的字节完全一致，
    否则"截图溯源"演示里的原图与截图不同源，指纹永远对不上。"""
    for n, w, h, rgb, texts, _d in SAMPLES:
        if n == name:
            return png(w, h, rgb, texts, seed=sample_seed(n))
    raise KeyError(name)


def screenshot(data: bytes, scale: float = 1.0, border: int = 18) -> bytes:
    """模拟截图：放大 → 加设备边框 → JPEG 质量 82 重编码。
    元数据天然不会带上（PIL 新建图像不继承任何 info）。"""
    src = Image.open(io.BytesIO(data)).convert("RGB")
    w, h = int(src.width * scale), int(src.height * scale)
    src = src.resize((w, h), Image.LANCZOS)

    canvas = Image.new("RGB", (w + border * 2, h + border * 2 + 26), (238, 238, 238))
    canvas.paste(src, (border, border + 26))
    d = ImageDraw.Draw(canvas)
    # 画出典型的截图工具 UI 痕迹（标题栏），让尺寸与内容都更像真实截图
    d.rectangle([0, 0, canvas.width, 26], fill=(232, 232, 232))
    d.ellipse([10, 8, 20, 18], fill=(255, 96, 92))
    d.ellipse([30, 8, 40, 18], fill=(255, 189, 68))
    d.ellipse([50, 8, 60, 18], fill=(39, 201, 63))

    buf = io.BytesIO()
    canvas.save(buf, "JPEG", quality=82, optimize=True)
    return buf.getvalue()


PLAN = [
    ("10_screen_of_c2pa.jpg", "04_c2pa_ai_source.png", 1.6, "从 C2PA 声明图截屏"),
    ("11_screen_of_clean.jpg", "01_clean_photo.png", 1.0, "从人工原创图截屏（禁止误判为 AI）"),
    ("12_screen_of_sd.jpg", "02_sd_webui.png", 1.0, "从 SD 参数图截屏"),
]


def main() -> None:
    out_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "samples", "screenshot")
    os.makedirs(out_dir, exist_ok=True)
    for name, src, scale, desc in PLAN:
        out = screenshot(_source(src), scale=scale)
        path = os.path.join(out_dir, name)
        with open(path, "wb") as f:
            f.write(out)
        im = Image.open(io.BytesIO(out))
        print(f"{name:28} {len(out):>7} bytes  {im.size[0]}x{im.size[1]}  {desc}")

    # 额外产出一张裁剪版，只用于测试，不入 demo 列表
    cropped = Image.open(io.BytesIO(screenshot(_source("04_c2pa_ai_source.png"), 1.6)))
    w, h = cropped.size
    box = (int(w * .12), int(h * .15), int(w * .88), int(h * .85))
    buf = io.BytesIO()
    cropped.crop(box).save(buf, "JPEG", quality=85)
    with open(os.path.join(out_dir, "13_screen_cropped.jpg"), "wb") as f:
        f.write(buf.getvalue())
    print(f"{'13_screen_cropped.jpg':28} {buf.tell():>7} bytes  裁掉四周")


if __name__ == "__main__":
    main()
