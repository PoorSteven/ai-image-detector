"""感知哈希：像素级指纹，抗截图/缩放/重编码/裁剪。

为什么需要它：截图 = 把画面重新采样成一份全新的字节，
C2PA / EXIF / AIGC 字段全部物理消失，元数据三层探针直接归零。
但**像素结构还在**，所以它能回答"这份截图是从哪张已知图来的"。

关键设计：存一组**多比例中心裁剪**哈希，而不是一张哈希。
实测（tools/calibrate_phash.py）：

    同源变体（截图/低质/半尺寸/裁边 10~22%）距离  0~6
    异源图                                         24~34

间隔 4 倍，所以阈值定在 8/14 有充足余量。单张哈希做不到这点——
裁剪会把距离顶到 24，和异源图重叠。
"""

from __future__ import annotations

import io

_KEYS = ("phash", "phash_c", "dhash", "ahash")
# 中心裁剪比例：截图常带 UI 边框或裁掉一部分，存多个比例让原图能"反向吸收"这份偏移
CROP_RATIOS = (1.0, 0.86, 0.72, 0.58)
_DCT = None


def available() -> bool:
    try:
        import numpy  # noqa: F401
        from PIL import Image  # noqa: F401
        return True
    except ImportError:
        return False


def _resample():
    from PIL import Image
    return getattr(getattr(Image, "Resampling", Image), "LANCZOS")


def _gray(img, size: int):
    import numpy as np
    return np.asarray(img.convert("L").resize((size, size), _resample()), dtype=np.float64)


def _dct_matrix(n: int = 32):
    """DCT-II 正交矩阵。手写省掉 scipy 依赖——只有 1024 个数，没必要引入整个库。"""
    global _DCT
    if _DCT is None:
        import numpy as np
        k = np.arange(n).reshape(-1, 1)
        x = np.arange(n).reshape(1, -1)
        c = np.cos(np.pi * (2 * x + 1) * k / (2 * n)) * np.sqrt(2.0 / n)
        c[0] = c[0] / np.sqrt(2.0)
        _DCT = c
    return _DCT


def _bits_to_hex(bits) -> str:
    v = 0
    for b in bits.reshape(-1):
        v = (v << 1) | int(b)
    # 64 bit = 16 个十六进制位。写成 "064x" 会 padding 到 64 个字符，
    # 前 48 位恒为 0，指纹体积白涨 4 倍（老记录仍可正常比对，int() 不看长度）
    return format(v, "016x")


def _phash(img) -> str:
    import numpy as np
    d = _dct_matrix()
    low = (d @ _gray(img, 32) @ d.T)[:8, :8].reshape(-1)
    # DC 分量恒大于中位数，等价于丢弃；其余按中位数二值化
    return _bits_to_hex(low > np.median(low[1:]))


def _dhash(img) -> str:
    _dct_matrix()  # 仅确保 numpy 已导入
    import numpy as np
    g = np.asarray(img.convert("L").resize((9, 8), _resample()), dtype=np.float64)
    return _bits_to_hex(g[:, 1:] > g[:, :-1])


def _ahash(img) -> str:
    g = _gray(img, 8)
    return _bits_to_hex(g > g.mean())


def _center(img, ratio: float):
    w, h = img.size
    nw, nh = max(1, int(w * ratio)), max(1, int(h * ratio))
    return img.crop(((w - nw) // 2, (h - nh) // 2, (w + nw) // 2, (h + nh) // 2))


def fingerprint(data: bytes) -> tuple[dict | None, str | None]:
    """返回 (fp, 降级说明)。fp['bank'] 是多比例哈希组，比对用；单个哈希仅供展示。"""
    try:
        from PIL import Image
    except ImportError:
        return None, "phash_pillow_missing"
    try:
        import numpy  # noqa: F401
    except ImportError:
        return None, "phash_numpy_missing"
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
        if max(img.size) > 2048:   # 大图先缩，抑制截图放大带来的高频噪声
            img.thumbnail((2048, 2048))
        bank = [_phash(_center(img, r)) for r in CROP_RATIOS]
        return {
            "phash": bank[0],
            "phash_c": bank[2],
            "bank": bank,
            "dhash": _dhash(img),
            "ahash": _ahash(img),
            "w": img.size[0],
            "h": img.size[1],
        }, None
    except Exception as e:
        return None, f"phash_failed:{type(e).__name__}"


def hamming(a: str, b: str) -> int:
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def _bank_of(fp: dict) -> list[str]:
    """兼容旧记录：只有单个 phash 的记录也能参与比对。"""
    bank = fp.get("bank")
    if bank:
        return list(bank)
    return [x for x in (fp.get("phash"), fp.get("phash_c")) if x]


def distance(a: dict, b: dict) -> int:
    """两组哈希的交叉最小汉明距离——原图的多比例裁剪能吸收副本的边框/裁边偏移。"""
    ba, bb = _bank_of(a), _bank_of(b)
    if not ba or not bb:
        return 64
    return min(hamming(x, y) for x in ba for y in bb)
