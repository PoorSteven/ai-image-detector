"""截图/二次导出取证：回答"这份图是从别处截来的吗"。

为什么单独一层：截图后元数据全空，NO_AI_EVIDENCE 会被误读成"原图干净"。
必须在响应里显式区分"原始文件"和"衍生副本"，否则你的标签会替盗图者背书。

这类信号都只能算软证据（weight 很低），它的价值不在定性，而在**改变措辞**。
"""

from __future__ import annotations

import io

import config
from core.evidence import LEVEL_WEAK, Evidence

# 常见 AI 生成器的原生输出尺寸（bucket）。命中说明画面很可能未经缩放直接导出。
GEN_BUCKETS = {
    (1024, 1024), (1024, 1536), (1536, 1024), (1024, 1792), (1792, 1024),
    (832, 1216), (1216, 832), (1344, 768), (768, 1344), (1152, 896), (896, 1152),
    (896, 1152), (1248, 832), (832, 1248), (512, 512), (768, 768), (640, 640),
}

# 截图工具的典型输出尺寸（含系统缩放 1x/2x 常见值）
SCREEN_HINTS = {
    (1920, 1080), (2560, 1440), (3840, 2160), (2560, 1600), (2880, 1800),
    (1366, 768), (1440, 900), (1680, 1050), (1280, 720), (1080, 1920),
}


def _no_meta(data: bytes) -> bool:
    """整份文件不含任何元数据段——截图后必然如此。

    分格式判断很重要：字节级搜 'exif' 在 JPEG 上直接漏检（JPEG 的 EXIF 标记是
    APP1 + 'Exif\\0\\0'，大写 E，小写搜索根本找不到）。
    实测：这条修掉之前，所有 JPEG 都被误报成"元数据全失"。"""
    if data[:3] == b"\xff\xd8\xff":                       # JPEG
        return not any(s in data for s in (b"Exif\x00", b"http://ns.adobe.com/xap"))
    if data[:8] == b"\x89PNG\r\n\x1a\n":                  # PNG
        return not any(s in data for s in (b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"iCCP"))
    return b"exif" not in data.lower()


def derived_probe(data: bytes, mime: str, fp: dict | None) -> tuple[list[Evidence], str | None]:
    try:
        from PIL import Image
    except ImportError:
        return [], "forensics_pillow_missing"
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
    except Exception as e:
        return [], f"forensics_decode_failed:{type(e).__name__}"

    out: list[Evidence] = []
    size = img.size

    # 1) 元数据整体缺失
    if len(data) > 4096 and _no_meta(data):
        out.append(Evidence(
            "DERIVED_NO_METADATA", LEVEL_WEAK, config.W_DERIVED_NO_META, "forensics",
            "整份文件不含任何 EXIF/XMP 元数据段，典型截图或二次导出产物",
        ))

    # 2) 尺寸落在常见屏幕分辨率上
    if size in SCREEN_HINTS or (size[1], size[0]) in SCREEN_HINTS:
        out.append(Evidence(
            "DERIVED_SCREEN_SIZE", LEVEL_WEAK, config.W_DERIVED_SCREEN, "forensics",
            f"尺寸 {size[0]}×{size[1]} 恰为常见屏幕分辨率，符合整屏/窗口截取",
        ))

    # 3) 尺寸恰为 AI 生成器原生输出 bucket
    if size in GEN_BUCKETS or (size[1], size[0]) in GEN_BUCKETS:
        out.append(Evidence(
            "GEN_NATIVE_SIZE", LEVEL_WEAK, config.W_GEN_NATIVE_SIZE, "forensics",
            f"尺寸 {size[0]}×{size[1]} 是扩散模型原生输出 bucket，画面很可能未缩放直接导出",
        ))

    return out, None
