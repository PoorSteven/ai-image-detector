"""全部配置集中一处，只从环境变量读，绝不在代码里落密钥。"""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# --- 存储 ---
DATA_DIR = Path(os.environ.get("AID_DATA_DIR", BASE_DIR / "data"))
DB_PATH = DATA_DIR / "records.sqlite3"

# --- 接口鉴权：留空则本地调试免鉴权，生产必须设 ---
API_TOKEN = os.environ.get("AID_API_TOKEN", "")

# --- 输入约束（信任边界，不可放宽） ---
MAX_BYTES = int(os.environ.get("AID_MAX_BYTES", 20 * 1024 * 1024))
ALLOWED_MIME = {"image/jpeg", "image/png", "image/webp", "image/heic"}
# HEIC 无法用 Pillow 解码，但它常带 C2PA/Apple 元数据，仍允许字节级取证

# --- 可选第三方分类器：不配就跳过，接口照常工作 ---
SIGHTENGINE_USER = os.environ.get("SIGHTENGINE_API_USER", "")
SIGHTENGINE_SECRET = os.environ.get("SIGHTENGINE_API_SECRET", "")
CLASSIFIER_TIMEOUT = int(os.environ.get("AID_CLASSIFIER_TIMEOUT", 10))

# --- 结论阈值：误报代价高于漏报，阈值不许下调 ---
CONFIRM_SCORE = 85   # 有 hard 证据且达到此分 → AI_CONFIRMED
SUSPECT_SCORE = 55   # 达到此分 → AI_SUSPECTED
CLASSIFIER_WEIGHT_CAP = 40  # 分类器单独最多贡献 40 分，永远推不翻元数据

# --- 感知哈希同源比对（截图场景的主判据）---
# 64 bit pHash 交叉最小距离。实测（本项目真实样例，75 组同源变体 / 20 组异源）：
#   同源（截图 1.0~2.0 倍缩放 × 边框 0~40px × 裁边 8~18%）min=2 p50=4 p90=6 max=10
#   异源                                              min=22 p10=24
# 同源最差 10 与异源最好 22 之间留 12 bit。MATCH 定 12：吃掉全部同源变体，
# 仍距异源 10 bit。定 8 会漏掉距离 9~10 的同源样本（实测 1.3%，后果是明明库里有
# 原图却报"图库中未找到"，把真话变成假话）。NEAR 定 18 兜住更差的盗用件。
PHASH_MATCH = int(os.environ.get("AID_PHASH_MATCH", 12))
PHASH_NEAR = int(os.environ.get("AID_PHASH_NEAR", 16))   # 距异源最小 22 留 6 bit
# 同源命中且原图是 AI_CONFIRMED → 必须够 CONFIRM_SCORE 才配得上"继承"
W_DERIVED_MATCH = 92      # 原图 AI_CONFIRMED → 副本继承确认结论
W_DERIVED_NEAR = 78       # 原图 AI_SUSPECTED → 副本继承疑似结论（须 ≥ SUSPECT_SCORE）
W_DERIVED_FUZZY = 52      # 只"近似"命中（距离 > PHASH_MATCH）→ 封顶疑似下限以下

# --- 衍生件（截图/二次导出）软证据权重 ---
# 这些只改措辞、不定性：截图后元数据必然全失，不能因此就说"这张图干净"
W_DERIVED_NO_META = 18
W_DERIVED_SCREEN = 22
W_GEN_NATIVE_SIZE = 16

CONFIDENCE = {"AI_CONFIRMED": "high", "AI_SUSPECTED": "medium", "NO_AI_EVIDENCE": "none"}

VERDICT_NOTE = (
    "NO_AI_EVIDENCE 表示未发现任何 AI 标识，不等同于人工创作；"
    "结论应连同 evidence 与 sha256 一并留存，作为申诉与取证的依据。"
)

# 对调用方公布的口径，前端直接展示，避免各处自己写措辞
VERDICT_LABEL_CN = {
    "AI_CONFIRMED": "确认 AI 生成",
    "AI_SUSPECTED": "疑似 AI 生成",
    "NO_AI_EVIDENCE": "未发现 AI 标识",
}
