"""四层探针。每层都是可独立降级的函数：

    probe(bytes) -> (list[Evidence], str | None)

第二个返回值是降级说明（缺库、超时、未配置），会原样回写给调用方——
识别系统最怕"静默地少看一层却显示一切正常"，降级必须可见。
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import urllib.request

import config
from core.evidence import (Evidence, LEVEL_HARD, LEVEL_STRONG, LEVEL_WEAK,
                          SIGNATURES, context)


# ---------------- 第 1 层：原始字节扫描（零依赖，永不缺位） ----------------
def scan_bytes(data: bytes) -> tuple[list[Evidence], str | None]:
    blob = data.lower()
    out: list[Evidence] = []
    for code, level, weight, needle, detail in SIGNATURES:
        idx = blob.find(needle)
        if idx == -1:
            # Windows 系工具写 UTF-16LE 元数据，必须同时检查
            try:
                alt = needstxt = needle.decode("ascii").encode("utf-16-le")
                idx = blob.find(needstxt)
            except Exception:
                alt = None
            if idx == -1:
                continue
            detail = detail + "（UTF-16LE 元数据）"
        out.append(Evidence(code, level, weight, "bytes",
                            f"{detail} | 原文: {context(data, idx)}"))
    return out, None


# ---------------- 第 2 层：EXIF / XMP ----------------
_EXIF_KW = {
    "midjourney": ("EXIF_GENERATOR_MJ", LEVEL_STRONG, 68),
    "stable diffusion": ("EXIF_GENERATOR_SD", LEVEL_STRONG, 68),
    "dall-e": ("EXIF_GENERATOR_DALLE", LEVEL_STRONG, 68),
    "firefly": ("EXIF_GENERATOR_FF", LEVEL_STRONG, 68),
    "comfyui": ("EXIF_GENERATOR_CF", LEVEL_STRONG, 68),
}


def exif_probe(data: bytes) -> tuple[list[Evidence], str | None]:
    try:
        from PIL import Image
    except ImportError:
        return [], "pillow_missing_exif_skipped"
    out: list[Evidence] = []
    try:
        img = Image.open(io.BytesIO(data))
        tags: dict[str, str] = {}
        try:
            for k, v in (img.getexif() or {}).items():
                if isinstance(v, str):
                    tags[f"exif:{k}"] = v
        except Exception:
            pass
        for k, v in (img.info or {}).items():
            if isinstance(v, str):
                tags[f"info:{k}"] = v
        blob = " ".join(tags.values()).lower()
        for kw, (code, lvl, w) in _EXIF_KW.items():
            if kw in blob:
                out.append(Evidence(code, lvl, w, "exif", f"EXIF/XMP 含生成器标识: {kw}"))
        # 只记录软件名，不给高分——真人 PS 修图也写这个字段
        sw = tags.get("exif:305") or tags.get("info:Software") or ""
        if sw and not any(kw in sw.lower() for kw in _EXIF_KW):
            out.append(Evidence("EXIF_SOFTWARE", LEVEL_WEAK, 20, "exif",
                                f"图像软件标签: {sw[:60]}（中性信息，不作为 AI 判据）"))
        extras = {k: v[:80] for k, v in tags.items()
                  if k in ("exif:305", "info:Software", "info:parameters", "exif:315")}
        if extras:
            out.append(Evidence("EXIF_RAW_TAGS", LEVEL_WEAK, 0, "exif",
                                json.dumps(extras, ensure_ascii=False)))
        return out, None
    except Exception as e:
        return [], f"exif_read_failed:{type(e).__name__}"


# ---------------- 第 3 层：C2PA 验签 ----------------
def c2pa_probe(data: bytes) -> tuple[list[Evidence], str | None]:
    try:
        import c2pa
    except ImportError:
        return [], "c2pa_sdk_missing"
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".img", delete=False) as f:
            f.write(data)
            tmp = f.name
        report = None
        if hasattr(c2pa, "Reader"):
            with c2pa.Reader(tmp) as r:
                report = r.json()
        elif hasattr(c2pa, "read_file"):
            try:
                report = c2pa.read_file(tmp)
            except TypeError:
                report = c2pa.read_file(tmp, None)
        if not report:
            return [], "c2pa_no_manifest"
        text = report if isinstance(report, str) else json.dumps(report, ensure_ascii=False)
        out: list[Evidence] = []
        if "trainedAlgorithmicMedia" in text:
            out.append(Evidence("C2PA_VERIFIED_AI_SOURCE", LEVEL_HARD, 96, "c2pa",
                                "C2PA 清单可读且声明 digitalSourceType=trainedAlgorithmicMedia"))
        else:
            out.append(Evidence("C2PA_VERIFIED_MANIFEST", LEVEL_HARD, 72, "c2pa",
                                "C2PA 清单存在且可读取，未声明算法生成来源"))
        # 校验失败只代表"当前这份字节"，绝不能归因给原发布者
        if '"validation_state": "Invalid"' in text or '"validation_state":"Invalid"' in text:
            out.append(Evidence("C2PA_SIGNATURE_INVALID", LEVEL_WEAK, 0, "c2pa",
                                "签名校验未通过（多为副本被重新编码，不等于原图造假）"))
        return out, None
    except Exception as e:
        return [], f"c2pa_reader_failed:{type(e).__name__}"
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


# ---------------- 第 4 层：可选商用分类器 ----------------
def classifier_probe(data: bytes, mime: str) -> tuple[list[Evidence], str | None]:
    if not (config.SIGHTENGINE_USER and config.SIGHTENGINE_SECRET):
        return [], "classifier_not_configured"
    boundary = "----aidprobe"
    body = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="media"; filename="img"\r\n'
        f"Content-Type: {mime}\r\n\r\n"
    ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
    url = ("https://api.sightengine.com/1.0/check.json?models=genai"
           f"&api_user={config.SIGHTENGINE_USER}&api_secret={config.SIGHTENGINE_SECRET}")
    try:
        req = urllib.request.Request(url, data=body,
                                     headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
        with urllib.request.urlopen(req, timeout=config.CLASSIFIER_TIMEOUT) as resp:
            payload = json.loads(resp.read().decode("utf-8", "ignore"))
        prob = float(payload.get("type", {}).get("ai_generated", 0))
        # 权重封顶，且永不与其他证据相加成 "confirmed"
        w = int(min(prob, 1.0) * config.CLASSIFIER_WEIGHT_CAP)
        return [Evidence("CLASSIFIER_AI_PROB", LEVEL_WEAK, w, "classifier",
                         f"商用分类器 AI 概率={prob:.2f}（软证据，仅作参考）")], None
    except Exception as e:
        return [], f"classifier_failed:{type(e).__name__}"


PROBES = [("bytes", scan_bytes), ("exif", exif_probe), ("c2pa", c2pa_probe)]
