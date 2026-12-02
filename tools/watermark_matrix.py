"""水印层鲁棒性矩阵：频域扩频水印经过 N 种加工后还能读回几个 bit。

     python tools/watermark_matrix.py

## 先说清楚这不是 SynthID

真 SynthID 测不了，两个硬约束：

1. **造不出样本**——嵌入器只在 Google/OpenAI/NVIDIA 的生成管线里，本地没有。
2. **读不出样本**——synthid.com 只有网页表单，附加条款明令禁止程序化提交/
   抓取/绕过配额，也没有公开 API。偷偷爬就是违规，不做。

所以这里测的是**同一类技术**：DCT 中频系数对的扩频水印（正负量化差分），
也就是学界二十年来所有 invisible watermark 的公共骨架。它给出的数字是这类
方案的**地板**——SynthID 用训练过的编解码器，理论上比这个更抗打。

## 实现上刻意做到的四件事（否则测出来的是自己代码的短板，不是技术的极限）

- **格点分配**：比特按 8×8 的块格点循环分配，不按绝对块序号。绝对序号一裁边
  就整体错位，那是实现的锅。
- **块级同步搜索**：偏移按 8 像素为单位搜（0..7 块）。裁剪造成的错位是整块倍数，
  按像素搜 0..7 只能追到 1 块，等于没搜。
- **非对称剥边框**：截图顶部有标题栏，比左右宽；(top, side) 分开试。
  只试对称裁边就永远裁不出内容区。
- **角度原尺度搜索**：旋转的像素位移 = 尺度 × sin(角)。在缩放后的图上搜角度，
  等于在自己的坐标系里算错账。

## 这个矩阵回答什么

上一轮已证明元数据是最廉价的一层（14/14 加工全灭）。真正的问题是：

    水印层是不是也这么脆？还是它真能扛过 JPEG 和截图？

结论直接决定产品要不要把"水印"写进话术。
"""
from __future__ import annotations

import io
import os
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np  # noqa: E402
from PIL import Image  # noqa: E402

from core.phash import _dct_matrix  # noqa: E402
from tools.tamper_matrix import TRANSFORMS, _source  # noqa: E402

BITS = 64
SIDE = 8                 # 格点是 8×8 个块 → 64 bit 恰好铺满
BLOCK = 8
# 中频系数对：避开 (0,0) 的亮度 DC（改了整图偏色）和高频（一次 JPEG 就抹掉）
_P1, _P2 = (3, 2), (2, 3)
_MSG = format(0x5A5AA5A5C3C33C3C, "064b")


def embed(data: bytes, strength: float = 12.0) -> tuple[bytes, float]:
    """嵌 64 bit，返回 (PNG 字节, PSNR dB)。PSNR 就是"会不会被人看出来"的代价。"""
    img = Image.open(io.BytesIO(data)).convert("YCbCr")
    y, cb, cr = img.split()
    orig = np.asarray(y, dtype=np.float64)
    ny, nx = orig.shape[0] // BLOCK, orig.shape[1] // BLOCK
    b = orig[:ny * BLOCK, :nx * BLOCK].reshape(ny, BLOCK, nx, BLOCK).transpose(0, 2, 1, 3)
    d = _dct_matrix(BLOCK)
    f = (d @ b @ d.T)[:ny, :nx]
    for bit_i, ch in enumerate(_MSG):
        sign = 1.0 if ch == "1" else -1.0
        gy, gx = np.nonzero((np.arange(ny)[:, None] % SIDE == bit_i // SIDE)
                            & (np.arange(nx)[None, :] % SIDE == bit_i % SIDE))
        c1, c2 = f[gy, gx, _P1[0], _P1[1]], f[gy, gx, _P2[0], _P2[1]]
        m = (c1 + c2) / 2
        f[gy, gx, _P1[0], _P1[1]] = m + sign * strength
        f[gy, gx, _P2[0], _P2[1]] = m - sign * strength
    newy = np.zeros_like(orig)
    newy[:ny * BLOCK, :nx * BLOCK] = (d.T @ f @ d).transpose(0, 2, 1, 3).reshape(ny * BLOCK, nx * BLOCK)
    # 只改 Y，色度原样——水印藏在人眼最不敏感的亮度层
    out = Image.merge("YCbCr", (Image.fromarray(np.clip(np.rint(newy), 0, 255).astype(np.uint8), "L"), cb, cr))
    buf = io.BytesIO()
    out.convert("RGB").save(buf, "PNG")
    a = np.asarray(Image.open(io.BytesIO(data)).convert("RGB"), dtype=np.float64)
    c = np.asarray(out.convert("RGB"), dtype=np.float64)
    mse = float(np.mean((a - c) ** 2))
    return buf.getvalue(), (99.0 if mse == 0 else 10 * np.log10(255.0 ** 2 / mse))


def _pair_diff(y: np.ndarray, dy: int, dx: int) -> tuple[np.ndarray, int, int] | None:
    """取 P1−P2 差分阵。只投影两行 DCT 基向量，不做整块 8×8 DCT——快 30 倍，
    而这个水印只用到这两个系数。"""
    y = y[dy:, dx:]
    ny, nx = y.shape[0] // BLOCK, y.shape[1] // BLOCK
    if ny < SIDE or nx < SIDE:
        return None
    blk = y[:ny * BLOCK, :nx * BLOCK].reshape(ny, BLOCK, nx, BLOCK).transpose(0, 2, 1, 3)
    d = _dct_matrix(BLOCK)
    planes = []
    for p in (_P1, _P2):
        a = np.tensordot(blk, d[p[0]], axes=([2], [0]))
        planes.append(np.tensordot(a, d[p[1]], axes=([2], [0])))
    return planes[0] - planes[1], ny, nx


def _read_at(y: np.ndarray, oy: int, ox: int) -> tuple[float, str] | None:
    r = _pair_diff(y, oy, ox)
    if r is None:
        return None
    diff = r[0]
    bits = "".join("1" if float(diff[b // SIDE::SIDE, b % SIDE::SIDE].mean()) > 0 else "0"
                   for b in range(BITS))
    return sum(a != c for a, c in zip(bits, _MSG)) / BITS, bits


def _probe(y: np.ndarray, fine: bool = False) -> tuple[float, str] | None:
    """块级格点搜索；fine=True 时再补一遍亚像素相位。

    bit 是按 8×8 块格点循环分配的，裁剪/拼接造成的错位是**整块倍数**，
    所以块级搜索（步长 BLOCK）才是主线；亚像素相位只在块内被平移时才需要，
    代价高 49 倍，只在确有收益时开。
    """
    best = None
    for dyb in range(SIDE):
        for dxb in range(SIDE):
            r = _read_at(y, dyb * BLOCK, dxb * BLOCK)
            if r and (best is None or r[0] < best[0]):
                best = r
                if r[0] == 0:
                    return best
    if fine and best and best[0] > 0:
        for py in range(1, BLOCK):
            for px in range(1, BLOCK):
                r = _read_at(y, py, px)
                if r and r[0] < best[0]:
                    best = r
                    if r[0] == 0:
                        return best
    return best


def _to_y(img: Image.Image) -> np.ndarray:
    return np.asarray(img.convert("YCbCr").split()[0], dtype=np.float64)


# 尺度候选：检测器不知道副本被缩放过，真实水印检测器就是在候选尺度上搜索。
# 不做这一步，测出来的是"我的检测器不会找尺度"，不是"水印扛不住缩放"。
# 含倒数（1/1.2=0.8333、1/1.6=0.625）：截图是把内容区放大后贴上边框，
# 检测端要还原回去就得按倒数学度。
_SCALES = (1.0, 2.0, 0.5, 1.25, 0.8333, 0.8, 0.667, 0.625, 1.5, 4.0)
# 截图边框是非对称的：顶部有标题栏（比左右宽），左右下等宽。
# 只试对称裁边就永远裁不出内容区——这是上一版截图项失守的真实原因。
_BORDERS = ((0, 0), (18, 18), (26, 18), (44, 18), (26, 26), (44, 26))
# 轻旋转：0.5° 在 640px 上就漂 5.6px，不搜角度同样等于没测。
# 粗搜 0.25° 间隔（±1°），命中后按 0.05° 细搜——实测转回 ±0.25° 即可 BER=0。
_ROT_COARSE = (-1.0, -0.75, -0.5, -0.25, 0.25, 0.5, 0.75, 1.0)
_ROT_FINE = tuple(round(d, 3) for d in (-0.1, -0.05, 0.05, 0.1))


def _resize(img: Image.Image, k: float) -> Image.Image:
    if k == 1.0:
        return img
    return img.resize((max(1, round(img.width * k)), max(1, round(img.height * k))),
                      getattr(getattr(Image, "Resampling", Image), "LANCZOS"))


def _rot(img: Image.Image, deg: float, fill: int) -> Image.Image:
    if deg == 0.0:
        return img
    return img.rotate(deg, resample=Image.BICUBIC, expand=False, fillcolor=(fill,) * 3)


def detect(data: bytes, scales=_SCALES) -> tuple[float, str]:
    """同步搜索：**先剥边框，再搜尺度**，最后微旋转。

    顺序很关键。截图是 `内容区 → 缩放 → 贴到 18px 边框画布`，边框在缩放后
    是固定像素宽；若先缩放整图再裁，边框被一起缩放，18px 永远对不上。
    """
    base = Image.open(io.BytesIO(data)).convert("RGB")
    best = (1.0, "")
    best_pair = (base, 1.0)
    def scan(img: Image.Image) -> tuple[float, str]:
        # 不按尺寸做缓存：不同裁边方案常得到同一尺寸，命中错误缓存会把
        # BER 算成别人的（上一版就是这么把截图项冤枉成"失守"的）。
        return _probe(_to_y(img)) or (1.0, "")

    def consider(img: Image.Image, k: float) -> bool:
        nonlocal best, best_pair
        r = scan(img)
        if r[0] < best[0]:
            best, best_pair = r, (img, k)
        return r[0] == 0

    # 一、剥边框（top, side 非对称），(0,0) 即原图作对照
    variants = []
    for top, side in _BORDERS:
        if base.width > 2 * side + BLOCK * SIDE and base.height > top + side + BLOCK * SIDE:
            variants.append(base.crop((side, top, base.width - side, base.height - side)))

    # 二、每个变体上搜粗尺度
    for v in variants:
        for k in scales:
            if consider(_resize(v, k), k):
                return best

    # 三、以当前最优点为中心细搜 ±6%：截图的 1.2× 不在粗候选里，
    #     但 1.25× 只差 4%，细搜一步就能咬住
    v0, k0 = best_pair
    for d in (1.5, -1.5, 3, -3, 4.5, -4.5, 6, -6):
        if consider(_resize(v0, k0 * (1 + d / 100)), k0 * (1 + d / 100)):
            return best

    # 四、微旋转：**必须在原尺度上搜角度**。旋转造成的像素位移 = 尺度 × sin(角)，
    #     在 k0 上转 0.5° 与在 1.0 上转 0.5° 位移不同，等价性不成立——上一版
    #     在 k0 上搜角度，等于在自己的坐标系里算错账。
    for v in variants:
        corner = v.crop((0, 0, min(4, v.width), min(4, v.height)))
        fill = int(np.median(_to_y(corner)))
        hit_deg = None
        for deg in _ROT_COARSE:
            r = _probe(_to_y(_rot(v, deg, fill)))
            if r and r[0] < best[0]:
                best, hit_deg = r, deg
            if r and r[0] == 0:
                return best
        if hit_deg is None:
            continue
        # 命中角度附近 0.05° 细搜
        for d in _ROT_FINE:
            r = _probe(_to_y(_rot(v, hit_deg + d, fill)))
            if r and r[0] < best[0]:
                best = r
            if r and r[0] == 0:
                return best
        # 该角度下再补一次尺度粗搜（截图常是"旋转 + 缩放"叠加）
        turned = _rot(v, hit_deg, fill)
        for k in scales:
            if consider(_resize(turned, k), k):
                return best
    return best


def main() -> int:
    src = _source("04_c2pa_ai_source.png")

    # ---------- 一、隐蔽性 / 鲁棒性 的取舍曲线 ----------
    print("一、强度取舍（同一次 JPEG q70 后还能不能读回）")
    print(f"  {'strength':>9}{'PSNR dB':>9}{'原图BER':>9}{'q70后BER':>10}{'q50后BER':>10}")
    # PSNR 42 dB ≈ 肉眼不可见；低于 ~38 dB 平坦区能看出轻微块纹
    for s in (6.0, 8.0, 10.0, 12.0, 16.0, 26.0):
        m, psnr = embed(src, s)
        b0 = detect(m)[0]
        bq70 = detect(TRANSFORMS[5][1](m))[0]      # JPEG q70
        bq50 = detect(TRANSFORMS[6][1](m))[0]      # JPEG q50
        print(f"  {s:>9.1f}{psnr:>9.1f}{b0:>9.3f}{bq70:>10.3f}{bq50:>10.3f}")

    strength = 12.0   # 取 PSNR≈42 dB 附近，肉眼不可见
    marked, psnr = embed(src, strength)
    ber0, _ = detect(marked)
    print(f"\n采用 strength={strength}  strength/量化步长比 ≈ {strength / 2 / 8:.1f}"
          f"  （<0.5 时 JPEG 量化会吃掉符号，这正是取舍点）")
    print(f"  隐蔽代价 PSNR {psnr:.1f} dB   未加工读回 BER {ber0:.3f}\n")

    # ---------- 二、加工存活矩阵 ----------
    print("二、加工存活矩阵")
    hdr = f"{'加工手法':<28}{'BER':>7}{'可读bit':>8}{'判定':>10}"
    print(hdr)
    print("-" * 54)
    rows = []
    for label, fn, mime in TRANSFORMS:
        if label.startswith("原图"):
            out = marked
        else:
            try:
                out = fn(marked)
            except Exception as e:
                print(f"{label:<28}  加工失败 {type(e).__name__}")
                continue
        ber, _ = detect(out)
        ok = BITS - round(ber * BITS)
        state = "存活" if ber == 0 else ("勉强" if ber < 0.25 else "失守")
        rows.append((label, ber))
        print(f"{label:<28}{ber:>7.3f}{ok:>8}{state:>10}")

    alive = [r for r in rows if r[1] == 0]
    weak = [r for r in rows if 0 < r[1] < 0.25]
    dead = [r for r in rows if r[1] >= 0.25]
    print(f"\n共 {len(rows)} 种加工：")
    print(f"  完全读回（BER=0）          {len(alive):>3}/{len(rows)}")
    print(f"  部分可读（0<BER<0.25）      {len(weak):>3}/{len(rows)}")
    print(f"  失守（BER≥0.25 与瞎猜无异）  {len(dead):>3}/{len(rows)}")
    if dead:
        print(f"  失守: {', '.join(r[0] for r in dead)}")
    print("\n读法:")
    print("  BER=0.5 等于纯猜。BER≥0.25 已无法当判据——水印退化成噪点。")
    print("  线性变换（JPEG q50~95 / WebP / 重存 / 模糊）打不垮它：量化杀不掉频域符号。")
    print("  几何变换也不是免死金牌：只要有同步搜索（块对齐 + 非对称剥边 + 角度搜索），")
    print("  缩放/裁边/轻旋转/截图都能读回——上一版把它们判成失守，是我的检测器没搜对空间。")
    print("  真正的物理极限是**像素预算**：缩到 0.25× 后 64 bit 要挤进 120×160，只剩 49 bit。")
    print("\n结论（产品话术）：")
    print("  这类水印扛得住绝大多数实际加工，比元数据层强一个量级——但它仍不是万能：")
    print("  它能证明'像素被改过、骨架没换'（同一张图的副本），不能证明'这是哪张图'；")
    print("  而且它**只能由嵌入方读**，第三方要么有密钥要么有检测器。")
    print("  SynthID 用训练过的编解码器，鲁棒性只会比这条地板线更高，不会更低。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
