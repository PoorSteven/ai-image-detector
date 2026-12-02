"""阈值标定：用有真实纹理的图测 pHash 在截图/缩放/裁剪/压缩下的稳定性。

纯色样例（samples/ 里那几张）哈希会退化成全零或单 bit 重复，无法标定阈值，
所以这里现生成一批"有纹理的假照片"——渐变背景 + 噪点 + 图形 + 文字块，
够像真实图像，又不需要任何外部素材或网络。

    python tools/calibrate_phash.py
"""

from __future__ import annotations

import io
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PIL import Image, ImageDraw, ImageFilter  # noqa: E402

from core.phash import distance, fingerprint, hamming  # noqa: E402


def fake_photo(seed: int, size=(900, 1200)) -> Image.Image:
    rng = random.Random(seed)
    w, h = size
    img = Image.new("RGB", size)
    px = img.load()
    top = (rng.randrange(40, 140), rng.randrange(60, 160), rng.randrange(90, 190))
    bot = (rng.randrange(120, 230), rng.randrange(90, 180), rng.randrange(60, 140))
    for y in range(h):
        t = y / h
        row = tuple(int(top[i] * (1 - t) + bot[i] * t) for i in range(3))
        for x in range(w):
            n = rng.randrange(-12, 13)
            px[x, y] = (max(0, min(255, row[0] + n)),
                        max(0, min(255, row[1] + n)),
                        max(0, min(255, row[2] + n)))
    d = ImageDraw.Draw(img)
    for _ in range(rng.randrange(4, 9)):
        x0, y0 = rng.randrange(0, w), rng.randrange(0, h)
        x1, y1 = x0 + rng.randrange(80, 420), y0 + rng.randrange(80, 420)
        d.ellipse([x0, y0, x1, y1], fill=(rng.randrange(256),) * 3)
    return img.filter(ImageFilter.GaussianBlur(1.2))


def screenshot_like(img: Image.Image, quality=82) -> bytes:
    w, h = img.size
    canvas = Image.new("RGB", (w + 36, h + 62), (238, 238, 238))
    canvas.paste(img, (18, 44))
    d = ImageDraw.Draw(canvas)
    d.rectangle([0, 0, canvas.width, 34], fill=(228, 228, 228))
    buf = io.BytesIO()
    canvas.save(buf, "JPEG", quality=quality, optimize=True)
    return buf.getvalue()


def to_jpeg(img: Image.Image, quality=90) -> bytes:
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=quality)
    return buf.getvalue()


def cropped(img: Image.Image, r=0.1) -> Image.Image:
    w, h = img.size
    return img.crop((int(w * r), int(h * r), int(w * (1 - r)), int(h * (1 - r))))


def main() -> int:
    same_d, diff_d = [], []
    for seed in range(6):
        img = fake_photo(seed)
        base = to_jpeg(img)
        f0, _ = fingerprint(base)

        for cand in (screenshot_like(img), to_jpeg(img, 60),
                     to_jpeg(img.resize((img.width // 2, img.height // 2))),
                     to_jpeg(cropped(img, .10))):
            fc, _ = fingerprint(cand)
            same_d.append(distance(f0, fc))

        other, _ = fingerprint(to_jpeg(fake_photo(seed + 100)))
        fd, _ = fingerprint(to_jpeg(fake_photo(seed + 100)))
        diff_d.append(min(hamming(f0["phash"], fd["phash"]),
                          hamming(f0["phash_c"], fd["phash_c"])))

    same_d.sort()
    diff_d.sort()
    print(f"同源变体（截图/低质/半尺寸/裁边）距离: min={same_d[0]} "
          f"p90={same_d[int(len(same_d) * .9)]} max={same_d[-1]}")
    print(f"异源图距离: min={diff_d[0]} p10={diff_d[int(len(diff_d) * .1)]} "
          f"max={diff_d[-1]}")
    ok = same_d[int(len(same_d) * .9)] < diff_d[0]
    print(f"\n{'可分' if ok else '重叠！阈值不可用'}："
          f"建议 MATCH≤{same_d[int(len(same_d)*.9)]}，NEAR≤{diff_d[0]-1}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
