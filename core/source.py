"""同源溯源：把"从已知图上截下来的图"接回原图的证据链。

这是截图问题唯一的正面解法。逻辑很短但很关键：

    截图 = 元数据全失 + 像素还在
    → 拿像素指纹去查库
    → 命中已知 AI 图 → 该图不是"无标识"，而是"标识被二次导出销毁"
    → 继承原图结论，并明确标注这是衍生件

**权重必须继承原图结论，绝不按"命中"一刀切**。否则画师的原创图被人截图盗用、
平台反手给它打上"确认 AI 生成"——这是最不能犯的错，比漏报严重得多。

反向也成立：命中已知**人工原创**图 → 说明这张截图是盗用他人的真人作品，
这是图片平台比 AI 识别更需要抓的事（版权风险），所以也回写出来。
"""

from __future__ import annotations

import config
from core.evidence import LEVEL_STRONG, LEVEL_WEAK, Evidence
from core.phash import distance

# 原图结论 → 副本继承的权重。CONFIRMED 才够 CONFIRM_SCORE，
# SUSPECTED 只到"疑似"，CLEAN 一律不给分（只报版权风险）。
_INHERIT = {
    "AI_CONFIRMED": config.W_DERIVED_MATCH,
    "AI_SUSPECTED": config.W_DERIVED_NEAR,
}

def match(fpv: dict | None, candidates: list[dict],
          self_sha: str | None = None) -> tuple[Evidence | None, dict | None]:
    """candidates: [{sha256, phash, phash_c, verdict, score, label_stripped}]

    `self_sha` 必须传：这张图自己就在库里（第一次分析时已写入），
    不过滤掉它就会 distance(X,X)=0，自己成为自己的"原图"，
    结论等于自己给自己作证——这不是溯源，是同义反复。
    """
    if not fpv or not candidates:
        return None, None

    best = None
    best_d = 999
    for cand in candidates:
        if not (cand.get("bank") or cand.get("phash")):
            continue
        if self_sha and cand.get("sha256") == self_sha:
            continue   # 同一份字节，不是同源，是自己
        try:
            d = distance(fpv, cand)
        except (KeyError, ValueError):
            continue
        if d < best_d:
            best, best_d = cand, d

    if best is None or best_d > config.PHASH_NEAR:
        return None, None

    short = best["sha256"][:12]
    mother = best.get("verdict")
    confident = best_d <= config.PHASH_MATCH

    if mother not in _INHERIT:
        # 命中一张已判定"无 AI 标识"的图。距离够近才算盗用，仅仅"接近"不许指控——
        # 但也不许装作没看见：库里有距离 {best_d} 的近邻，就得说出来让人复核。
        if not confident:
            return Evidence(
                "DERIVED_NEAR_CLEAN_SOURCE", LEVEL_WEAK, 0, "phash",
                f"像素指纹与已存档的人工原创图 {short} 接近（距离 {best_d}，超出确证阈值 "
                f"{config.PHASH_MATCH}）：可能是同一作品的压缩/重排变体，也可能是巧合。"
                "本系统不据此打 AI 标签，建议人工比对后再定性",
            ), {"sha256": best["sha256"], "distance": best_d, "verdict": mother,
                "kind": "clean_near", "confident": False}
        return Evidence(
            "DERIVED_FROM_CLEAN_SOURCE", LEVEL_WEAK, 0, "phash",
            f"像素指纹与已存档的人工原创图 {short} 同源（距离 {best_d}）："
            "这是对真人作品的截取，请按版权/盗用流程处理",
        ), {"sha256": best["sha256"], "distance": best_d, "verdict": mother,
            "kind": "clean_source", "confident": True}

    # 距离够近 → 完整继承原图结论；只是接近 → 封顶为"疑似"，不下确认结论
    w = _INHERIT[mother] if confident else config.W_DERIVED_FUZZY
    detail = (f"像素指纹与已存档记录 {short} 同源（汉明距离 {best_d}"
              f"{'，指纹高度一致' if confident else '，仅近似，需人工复核'}），"
              f"该图判定为{config.VERDICT_LABEL_CN.get(mother, mother)}，"
              "本图为衍生副本，结论继承自原图")
    return (Evidence("DERIVED_SAME_SOURCE", LEVEL_STRONG, w, "phash", detail),
            {"sha256": best["sha256"], "distance": best_d, "verdict": mother,
             "kind": "ai_source", "confident": confident})
