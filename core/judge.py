"""判定引擎：证据 → 三态结论。这里是唯一允许下结论的地方。

铁律：
1. 分类器（CLASSIFIER_AI_PROB）单独永远不能产出 AI_CONFIRMED。
2. NO_AI_EVIDENCE ≠ 人工创作。
3. label_stripped = 有生成器残留，但所有合规声明字段都不见了 → 疑似人为清除。
4. 同源命中（DERIVED_SAME_SOURCE）= 原图有结论，这份是衍生副本 → 继承原图结论。
   截图不是"没检测到"，而是"证据在源头，只是被重新导出时销毁了"。
"""

from __future__ import annotations

import hashlib

import config
from core.evidence import (COMPLIANCE_CODES, LEVEL_HARD, LEVEL_STRONG,
                           LEVEL_WEAK, Evidence, dedupe)
from core.forensics import derived_probe
from core.phash import fingerprint
from core.probes import classifier_probe, c2pa_probe, exif_probe, scan_bytes
from core.source import match


def judge(ev: list[Evidence]) -> tuple[str, str, int]:
    if not ev:
        return "NO_AI_EVIDENCE", config.CONFIDENCE["NO_AI_EVIDENCE"], 0

    score = max(e.weight for e in ev)
    strong_count = sum(1 for e in ev if e.level in (LEVEL_HARD, LEVEL_STRONG))
    if strong_count >= 2:
        score = min(score + 8, 100)  # 多证据互证才小幅加权

    has_hard = any(e.level == LEVEL_HARD and e.weight >= 70 for e in ev)
    # 同源命中是强证据：它继承的是原图的 hard 结论，等价于 hard
    has_source = any(e.code == "DERIVED_SAME_SOURCE" and e.weight >= config.W_DERIVED_MATCH
                     for e in ev)
    # 只有分类器证据 → 最多 AI_SUSPECTED，哪怕它给了 1.0
    classifier_only = all(e.code == "CLASSIFIER_AI_PROB" for e in ev)

    if (has_hard or has_source) and not classifier_only and score >= config.CONFIRM_SCORE:
        return "AI_CONFIRMED", "high", score
    if score >= config.SUSPECT_SCORE or classifier_only:
        return "AI_SUSPECTED", "medium" if score >= config.SUSPECT_SCORE else "low", score
    return "NO_AI_EVIDENCE", "none", score


def analyze(data: bytes, mime: str, known: list[dict] | None = None) -> dict:
    degraded: list[str] = []
    ev: list[Evidence] = []
    self_sha = hashlib.sha256(data).hexdigest()

    for _layer, fn in (("bytes", scan_bytes),):
        got, err = fn(data)
        ev += got
        if err:
            degraded.append(err)
    got, err = exif_probe(data)
    ev += got
    if err:
        degraded.append(err)
    got, err = c2pa_probe(data)
    ev += got
    if err:
        degraded.append(err)
    got, err = classifier_probe(data, mime)
    ev += got
    if err:
        degraded.append(err)

    # --- 像素层：元数据被销毁后唯一还活着的一层 ---
    fp, err = fingerprint(data)
    if err:
        degraded.append(err)
    source_hit = None
    if fp:
        got, err = derived_probe(data, mime, fp)
        ev += got
        if err:
            degraded.append(err)
        got_src, source_hit = match(fp, known or [], self_sha)
        if got_src:
            ev.append(got_src)

    ev = dedupe(ev)

    # 同源命中且原图已确认 AI，但本副本合规字段全无 → 标识是被导出的，不是被抹的
    source_confirmed = bool(source_hit and source_hit.get("verdict") == "AI_CONFIRMED")
    if source_confirmed:
        present = {e.code for e in ev}
        if not (present & COMPLIANCE_CODES):
            ev.append(Evidence("META_LOST_BY_EXPORT", LEVEL_WEAK, 0,
                               "phash", "原图含合规声明，本副本的声明字段全部消失（二次导出所致，非人为擦除）"))
        ev = dedupe(ev)

    verdict, confidence, score = judge(ev)

    # 人为清除痕迹：有强证据，却找不到任何合规声明字段
    has_strong = any(e.level == LEVEL_STRONG and e.weight >= config.SUSPECT_SCORE for e in ev)
    has_compliance = any(e.code in COMPLIANCE_CODES for e in ev)
    # 主动清除 vs 被动丢失。
    # 实测（tools/tamper_matrix.py）：把 AI 声明精准删掉后，图里连"生成器残留"都一并
    # 没了（合规声明和参数块常常在同一个 chunk 里）。所以**单看这一份文件永远判不出来**，
    # 唯一可判的形态是：命中已存档的 AI 原图 + 本副本合规字段为空 = 有人删过。
    # 有 strong 却没合规字段那种情况，截图和编辑器都会产生，不算指控依据，只算 derived。
    # 只打标记、不动 verdict：误报代价高于漏报，撤销标识的指控必须留给人工复核。
    no_meta = any(e.code == "DERIVED_NO_METADATA" for e in ev)
    label_stripped_by_edit = bool(source_confirmed and not has_compliance and not no_meta)

    # 衍生件：有同源命中、或像素层出现"被重新导出"的痕迹
    derived = bool(source_hit) or any(
        e.code in ("DERIVED_NO_METADATA", "DERIVED_REENCODED", "DERIVED_SCREEN_SIZE")
        for e in ev)

    return {
        "verdict": verdict,
        "tag": verdict,
        "verdict_cn": config.VERDICT_LABEL_CN[verdict],
        "confidence": confidence,
        "score": score,
        # 截图场景：标识不是"被人抹了"，而是"整份文件被重新导出"
        "label_stripped": bool((has_strong and not has_compliance)
                               or (source_confirmed and not has_compliance)),
        "label_stripped_by_edit": label_stripped_by_edit,
        "derived": derived,
        "derived_kind": (source_hit or {}).get("kind") if source_hit else None,
        "source_hit": source_hit,
        "fingerprint": fp,
        "layer_counts": {
            "hard": sum(1 for e in ev if e.level == LEVEL_HARD),
            "strong": sum(1 for e in ev if e.level == LEVEL_STRONG),
            "weak": sum(1 for e in ev if e.level == LEVEL_WEAK),
        },
        "evidence": [e.as_dict() for e in ev],
        "degraded": degraded,
        "sha256": self_sha,
        "bytes": len(data),
        "mime": mime,
        "note": _note(verdict, derived, source_hit, label_stripped_by_edit),
    }


def _note(verdict: str, derived: bool, source_hit: dict | None,
          by_edit: bool = False) -> str:
    """措辞按结论动态变化——截图图必须换口径，否则 NO_AI_EVIDENCE 会替盗图者背书。"""
    kind = (source_hit or {}).get("kind")
    if by_edit:
        return ("该图与已存档的 AI 生成原图像素一致，但全部合规标识均已缺失，且文件不是"
                "截图产物（自带编辑软件元数据）：属于主动删除 AI 标识，"
                "违反《人工智能生成合成内容标识办法》第九条与 GB 45438-2025，"
                "请按违规处置并留存 source_hit.sha256 作为证据。")
    if kind == "clean_source":
        return ("该图为已存档人工原创作品的二次截取：AI 标识本就不存在，"
                "但存在盗用他人作品的风险，请按版权流程处理。")
    if kind == "clean_near":
        return ("该图与已存档的人工原创作品像素接近但未达确证阈值，"
                "系统不据此打 AI 标签；建议人工比对是否为同一作品的压缩/重排变体。")
    if source_hit:
        return ("该图为已知图的衍生副本（截图/二次导出），元数据已在导出时销毁；"
                "结论继承自已存档的原图，可凭 source_hit.sha256 追溯原图记录。")
    if derived:
        return ("检测到二次导出痕迹（整份文件不含任何元数据段），画面可能来自别处截取。"
                "本系统图库中未找到对应原图，建议补充原图后再判定。")
    return config.VERDICT_NOTE
