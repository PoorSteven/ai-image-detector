"""生成 5 张可自验证的样例图，覆盖全部结论分支。纯标准库，无 Pillow 也能跑。

    python tools/make_samples.py

产物在 samples/ 下：
  01_clean_photo.png          → NO_AI_EVIDENCE（真实照片，不能误报）
  02_sd_webui.png             → AI_SUSPECTED + label_stripped=True（参数在,合规字段被人抹掉）
  03_gb_aigc_label.png        → AI_CONFIRMED（国标隐式标识）
  04_c2pa_ai_source.png       → AI_CONFIRMED（C2PA 声明算法生成）
  05_editor_only.png          → NO_AI_EVIDENCE（只有 Photoshop 痕迹，只软证据，不可定性）
"""

from __future__ import annotations

import os
import struct
import zlib


def sample_seed(name: str) -> int:
    """样例图的确定性 seed：同一文件名永远产出同一字节。
    不用 hash()——字符串 hash 受 PYTHONHASHSEED 影响，重启即变，
    盘上的样例与 HTTP 下发的样例会对不上，指纹溯源直接失效。
    demo 路由与 make_samples 都走这里，保证只有一个真相。"""
    return zlib.crc32(name.encode()) % 9999


def _chunk(typ: bytes, payload: bytes) -> bytes:
    return (struct.pack(">I", len(payload)) + typ + payload
            + struct.pack(">I", zlib.crc32(typ + payload) & 0xFFFFFFFF))


def png(width: int, height: int, rgb: tuple[int, int, int], texts: dict[str, str],
        seed: int = 0) -> bytes:
    """纯标准库生成带纹理的图：渐变 + 噪点 + 几何块。
    为什么要纹理：纯色图的 pHash 会退化成全零/单 bit 重复，无法用于同源比对，
    那样的样例只能测元数据层，测不出像素层的真实行为。"""
    import random
    rng = random.Random(seed or (width * 131 + height * 17 + rgb[0]))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    base = rgb
    rows = []
    for y in range(height):
        t = y / max(1, height)
        rowrgb = tuple(int(base[i] * (1 - t) + (255 - base[i]) * t * .55) for i in range(3))
        row = bytearray()
        for x in range(width):
            wobble = int(26 * __import__("math").sin(x / width * 6.28 + t * 4))
            n = rng.randrange(-10, 11)
            row += bytes((max(0, min(255, rowrgb[0] + wobble + n)),
                          max(0, min(255, rowrgb[1] + wobble + n)),
                          max(0, min(255, rowrgb[2] + n * 2))))
        rows.append(b"\x00" + bytes(row))
    # 叠几个高对比几何块，给 DCT 提供中高频能量
    for _ in range(rng.randrange(3, 7)):
        cx, cy = rng.randrange(width), rng.randrange(height)
        r = rng.randrange(max(8, width // 10), max(16, width // 3))
        col = (rng.randrange(256), rng.randrange(256), rng.randrange(256))
        for y in range(max(0, cy - r), min(height, cy + r)):
            line = rows[y][1:]
            for x in range(max(0, cx - r), min(width, cx + r)):
                if (x - cx) ** 2 + (y - cy) ** 2 <= r * r:
                    line = line[:x * 3] + bytes(col) + line[x * 3 + 3:]
            rows[y] = b"\x00" + line
    raw = b"".join(rows)
    out = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr)
    for k, v in texts.items():
        out += _chunk(b"tEXt", k.encode("latin-1") + b"\x00" + v.encode("utf-8"))
    out += _chunk(b"IDAT", zlib.compress(raw, 6)) + _chunk(b"IEND", b"")
    return out


A1111_PARAMS = (
    "a portrait of a young woman, soft light\n"
    "Negative prompt: blurry, lowres, bad anatomy, watermark\n"
    "Steps: 28, Sampler: DPM++ 2M Karras, CFG scale: 7, Seed: 1234567890, "
    "Size: 768x1024, Model hash: 6ce0161689, Model: v1-5-pruned-emaonly"
)

SAMPLES: list[tuple[str, int, int, tuple[int, int, int], dict[str, str], str]] = [
    ("01_clean_photo.png", 480, 640, (108, 128, 148), {"Software": "Adobe Lightroom 13.2"}, "真实照片：无任何 AI 标识"),
    ("02_sd_webui.png", 480, 640, (148, 96, 128), {"parameters": A1111_PARAMS}, "SD 参数残留，合规字段被剥离"),
    ("03_gb_aigc_label.png", 480, 640, (72, 120, 108),
     {"AIGC": '{"AIGC":"1","Provider":"某AIGC平台","Label":"1","ContentProducer":"uid-0001","ProduceID":"img-20261201-0001"}'},
     "国标 GB 45438-2025 隐式标识"),
    ("04_c2pa_ai_source.png", 480, 640, (120, 96, 160),
     {"c2pa": 'jumbf manifest ... assertion digitalSourceType="http://cv.iptc.org/newscodes/digitalSource/trainedAlgorithmicMedia" generator="OpenAI"'},
     "C2PA 声明算法生成"),
    ("05_editor_only.png", 480, 640, (160, 140, 100), {"Software": "Adobe Photoshop 25.0"},
     "仅 Photoshop 痕迹：真人修图也会长这样，不可定性"),
]


def main() -> None:
    out_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")
    os.makedirs(out_dir, exist_ok=True)
    for name, w, h, rgb, texts, desc in SAMPLES:
        path = os.path.join(out_dir, name)
        with open(path, "wb") as f:
            f.write(png(w, h, rgb, texts, seed=sample_seed(name)))
        print(f"{name:26} {os.path.getsize(path):>7} bytes   {desc}")
    print(f"\n目录: {out_dir}")


if __name__ == "__main__":
    main()
