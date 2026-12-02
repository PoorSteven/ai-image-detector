"""证据模型与签名库。

设计要点：签名表是数据，不是代码。要加生成器只需往 SIGNATURES 加一行，
不用碰任何探测逻辑——这是让运维（你）能自己维护的关键。
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

LEVEL_HARD = "hard"
LEVEL_STRONG = "strong"
LEVEL_WEAK = "weak"

LEVEL_CN = {"hard": "硬证据·可验签", "strong": "强证据·生成管线残留", "weak": "软证据·仅参考"}


@dataclass
class Evidence:
    code: str
    level: str
    weight: int
    layer: str
    detail: str

    def as_dict(self) -> dict:
        d = asdict(self)
        d["level_cn"] = LEVEL_CN.get(self.level, self.level)
        return d


# (code, level, weight, 小写 ASCII needle, 说明)
SIGNATURES: list[tuple[str, str, int, bytes, str]] = [
    # ---- 硬证据：合规声明字段，出问题能被监管/法务引用 ----
    ("C2PA_AI_SOURCE", LEVEL_HARD, 95, b"trainedalgorithmicmedia",
     "C2PA/IPTC digitalSourceType 声明为算法生成"),
    ("GB_AIGC_LABEL", LEVEL_HARD, 88, b"aigc",
     "含 AIGC 的隐式标识字段（GB 45438-2025 强制要求）"),
    ("C2PA_MANIFEST", LEVEL_HARD, 70, b"c2pa",
     "存在 C2PA 内容凭证，但未见算法生成声明"),
    # ---- 强证据：生成管线残留，真实拍摄/手绘几乎不产生 ----
    ("SD_WEBUI_PARAMS", LEVEL_STRONG, 84, b"negative prompt",
     "Stable Diffusion WebUI 参数块残留"),
    ("SD_SAMPLER", LEVEL_STRONG, 80, b"sampler",
     "采样器字段，典型 A1111/ComfyUI 参数块"),
    ("COMFY_WORKFLOW", LEVEL_STRONG, 80, b"comfyui",
     "ComfyUI 工作流残留（含完整节点图）"),
    ("MIDJOURNEY", LEVEL_STRONG, 78, b"midjourney",
     "Midjourney 生成痕迹"),
    ("MJ_JOB", LEVEL_STRONG, 76, b"mj::job",
     "Midjourney job id 元数据"),
    ("NOVELAI", LEVEL_STRONG, 74, b"novelai",
     "NovelAI 生成痕迹"),
    ("SD_SOFTWARE", LEVEL_STRONG, 70, b"stable diffusion",
     "Stable Diffusion 软件标识"),
    ("ADOBE_FIREFLY", LEVEL_STRONG, 70, b"firefly",
     "Adobe Firefly 生成标识"),
    ("DALLE", LEVEL_STRONG, 70, b"dall-e",
     "DALL·E 生成标识"),
    ("OPENAI_IMG", LEVEL_STRONG, 66, b"openai",
     "OpenAI 生成侧标识（常与 C2PA 同现）"),
    # ---- 软证据：只是编辑软件痕迹，不足以定性 ----
    ("EDITOR_PHOTOSHOP", LEVEL_WEAK, 30, b"photoshop",
     "Photoshop 处理痕迹（真人修图同样会有，不可定性）"),
    ("EDITOR_CANVA", LEVEL_WEAK, 24, b"canva",
     "Canva 处理痕迹"),
]

# 合规声明字段集合：用于判断"标识是否被人为清除"
COMPLIANCE_CODES = {"GB_AIGC_LABEL", "C2PA_AI_SOURCE", "C2PA_VERIFIED_AI_SOURCE"}

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _printable_run(data: bytes, idx: int, before: int, after: int) -> bytes:
    """把命中点周围收紧到"连续可打印段"（含 0x00，UTF-16 需要）。

    为什么要这一步：固定 ±40/70 的窗口经常跨进 IDAT 这类压缩数据，
    此时 UTF-8 解码一堆控制字符，比例判据把 ASCII 原文误判成 UTF-16LE——
    解码出「桐瑯獯潨⁰」这种长得像中文、实际无法核对的乱码。
    取到的原文必须能被人逐字比对，否则取证证据等于没有。"""
    lo, hi = idx, idx
    while lo > 0 and idx - lo < before and (0x20 <= data[lo - 1] <= 0x7e or data[lo - 1] == 0):
        lo -= 1
    while hi < len(data) - 1 and hi - idx < after and (0x20 <= data[hi + 1] <= 0x7e or data[hi + 1] == 0):
        hi += 1
    return data[lo:hi + 1]


def context(data: bytes, idx: int, before: int = 40, after: int = 70) -> str:
    """截取命中位置原文——取证必须能被人逐字核对，布尔值没有说服力。
    元数据可能是 UTF-8 也可能是 UTF-16LE（Windows 系工具常见），取可读性更高的。"""
    chunk = _printable_run(data, idx, before, after)
    s = ""
    nul = chunk.count(0) / max(1, len(chunk))
    for enc in (("utf-16-le", "utf-8") if nul > 0.3 else ("utf-8", "utf-16-le")):
        cand = chunk.decode(enc, errors="ignore")
        if cand and sum(c.isprintable() or c == " " for c in cand) / len(cand) >= 0.8:
            s = cand
            break
    s = s or chunk.decode("latin-1", errors="ignore")
    s = s or chunk.decode("latin-1", errors="ignore")
    s = "".join(c if c.isprintable() else " " for c in s)
    s = _CTRL.sub(" ", s)
    return re.sub(r" +", " ", s).strip()[:110]


def dedupe(ev: list[Evidence]) -> list[Evidence]:
    """同 code 只留权重最高的一条，避免 PDF/多段元数据重复计分。"""
    best: dict[str, Evidence] = {}
    for e in ev:
        if e.code not in best or e.weight > best[e.code].weight:
            best[e.code] = e
    return sorted(best.values(), key=lambda x: -x.weight)
