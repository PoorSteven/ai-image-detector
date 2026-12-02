"""端到端自检：不依赖 pytest，python -m tools.selftest 直接跑。

覆盖 5 个分支结论 + 接口鉴权 + 缓存 + 申诉存档。
任何一个断言失败即非零退出，可直接接进 CI。
"""

from __future__ import annotations

import io
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools.make_samples import SAMPLES, png, sample_seed  # noqa: E402


def _bytes(name: str) -> bytes:
    """必须和 samples/ 盘上、demo 下发、HTTP 上传走同一份字节。
    用 seed=0 会测出一个用户根本拿不到的图，测出来的距离也不作数。"""
    for n, w, h, rgb, texts, _d in SAMPLES:
        if n == name:
            return png(w, h, rgb, texts, seed=sample_seed(n))
    raise KeyError(name)


def main() -> int:
    ok = 0
    fail = 0

    def check(label: str, cond: bool, detail=""):
        nonlocal ok, fail
        if cond:
            ok += 1
            print(f"  PASS  {label}")
        else:
            fail += 1
            print(f"  FAIL  {label}  {detail}")

    # --- 纯引擎层 ---
    from core.judge import analyze

    print("[引擎] 四层取证与三态判定")
    r1 = analyze(_bytes("01_clean_photo.png"), "image/png")
    check("干净照片 → NO_AI_EVIDENCE（零误报）",
          r1["verdict"] == "NO_AI_EVIDENCE" and r1["layer_counts"]["hard"] == 0, r1["verdict"])

    r2 = analyze(_bytes("02_sd_webui.png"), "image/png")
    check("SD 参数 → 疑似且标记标识被剥离",
          r2["verdict"] == "AI_SUSPECTED" and r2["label_stripped"] is True,
          f'{r2["verdict"]}/{r2["label_stripped"]}')

    r3 = analyze(_bytes("03_gb_aigc_label.png"), "image/png")
    check("国标 AIGC 字段 → AI_CONFIRMED",
          r3["verdict"] == "AI_CONFIRMED" and r3["score"] >= 85, f'{r3["verdict"]}/{r3["score"]}')

    r4 = analyze(_bytes("04_c2pa_ai_source.png"), "image/png")
    check("C2PA 算法声明 → AI_CONFIRMED",
          r4["verdict"] == "AI_CONFIRMED", r4["verdict"])

    r5 = analyze(_bytes("05_editor_only.png"), "image/png")
    check("仅编辑器痕迹 → 不可定性为 AI",
          r5["verdict"] == "NO_AI_EVIDENCE", f'{r5["verdict"]}/{r5["score"]}')

    check("每份结果都带 sha256（申诉必需）",
          all(len(r["sha256"]) == 64 for r in (r1, r2, r3, r4, r5)))
    check("降级状态显式回写", "degraded" in r1 and isinstance(r1["degraded"], list))

    # --- 截图场景：元数据被物理销毁，只剩像素 ---
    print("[截图] 二次导出取证与同源溯源")
    from tools.make_screenshot_samples import screenshot
    c2pa_shot = screenshot(_bytes("04_c2pa_ai_source.png"), scale=1.6)
    clean_shot = screenshot(_bytes("01_clean_photo.png"), scale=1.0)

    cold = analyze(c2pa_shot, "image/jpeg", [])
    check("截图冷启动：元数据全失 → 必须报 derived=True",
          cold["derived"] is True and "DERIVED_NO_METADATA" in
          [e["code"] for e in cold["evidence"]], cold["derived"])
    check("截图冷启动：不许把'无证据'说成干净（note 需换口径）",
          "二次导出" in cold["note"] and cold["note"] != r1["note"], cold["note"][:40])

    # 建库：原图入库后，截图应能回溯到它
    lib = [{"sha256": r["sha256"], "verdict": r["verdict"],
            "phash": r["fingerprint"]["phash"], "phash_c": r["fingerprint"]["phash_c"],
            "bank": r["fingerprint"]["bank"]} for r in (r4, r1)]

    hot = analyze(c2pa_shot, "image/jpeg", lib)
    check("截图溯源：命中 C2PA 原图 → 继承 AI_CONFIRMED",
          hot["verdict"] == "AI_CONFIRMED" and hot["score"] >= 85, hot["verdict"])
    check("截图溯源：返回可追溯的 source_hit.sha256",
          hot["source_hit"] and hot["source_hit"]["sha256"] == r4["sha256"],
          hot["source_hit"])
    check("截图溯源：标识是被导出销毁，标记 label_stripped",
          hot["label_stripped"] is True, hot["label_stripped"])

    # 最关键的反向断言：画师的图被截屏，绝不能被打成 AI
    clean_hot = analyze(clean_shot, "image/jpeg", lib)
    check("★ 人工原创图被截屏 → 禁止误判为 AI",
          clean_hot["verdict"] == "NO_AI_EVIDENCE" and clean_hot["score"] < 55,
          f'{clean_hot["verdict"]}/{clean_hot["score"]}')
    check("人工原创图被截屏 → 标出盗用风险而非 AI 结论",
          clean_hot["derived_kind"] == "clean_source", clean_hot["derived_kind"])

    # 阈值回归保护：实测同源最差距离是 10，MATCH 必须 ≥ 10 才认得出。
    # 曾经 MATCH=8 把这类样本判成"库里没有"，把真话变成假话。
    import config as _cfg
    real_d = (clean_hot["source_hit"] or {}).get("distance")
    check("★ PHASH_MATCH 必须覆盖全部实测同源距离（当前最差 %s）" % real_d,
          real_d is not None and real_d <= _cfg.PHASH_MATCH
          and _cfg.PHASH_MATCH < 22,  # 22 是实测异源最小距离，不能越过
          f'd={real_d} MATCH={_cfg.PHASH_MATCH}')

    # 异源图不许被错认成同源
    other = analyze(_bytes("05_editor_only.png"), "image/png", lib)
    check("异源图 → 同源比对不产生误命中",
          other["source_hit"] is None, other["source_hit"])

    # 循环继承：衍生件若也能当原图，第二次上传同一张截图会命中自己，
    # 把"继承来的结论"当"原始证据"再继承一次 —— 证据链自己给自己作证
    from store import db as _db
    _db.init()
    for r in (r4,):
        _db.save(r)
    shot_res = analyze(c2pa_shot, "image/jpeg", _db.candidates())
    _db.save(shot_res)
    check("★ 衍生件不入候选集（防循环继承）",
          all(c["sha256"] != shot_res["sha256"] for c in _db.candidates()),
          f'libr={len(_db.candidates())}')
    check("同一张截图二次上传，仍命中原图而非命中自己",
          (analyze(c2pa_shot, "image/jpeg", _db.candidates())["source_hit"] or {}).get("sha256")
          == r4["sha256"], "self-loop")

    # --- 篡改鲁棒性：实测结论必须被钉住，防止以后改坏 ---
    print("[篡改] 元数据攻击与主动清除识别")
    from tools.make_screenshot_samples import screenshot
    from tools.tamper_matrix import t_jpeg, t_strip_with_editor
    tsrc = _bytes("04_c2pa_ai_source.png")
    tlib = [{"sha256": r4["sha256"], "verdict": r4["verdict"], "score": r4["score"],
             "phash": r4["fingerprint"]["phash"], "phash_c": r4["fingerprint"]["phash_c"],
             "bank": r4["fingerprint"]["bank"]}]

    # 指纹必须是 64 bit = 16 个十六进制位。写成 "064x" 会 padding 成 64 个字符，
    # 前 48 位恒为 0，体积白涨 4 倍（这个 bug 真实存在过）
    check("★ pHash 必须是 16 位 hex（64 bit），不是 64 字符",
          len(r4["fingerprint"]["phash"]) == 16
          and r4["fingerprint"]["phash"].strip("0") != "", r4["fingerprint"]["phash"])

    strip = analyze(t_strip_with_editor(tsrc), "image/png", tlib)
    check("★ 保留软件名+精准删 AI 声明 → 判为主动清除 BY_EDIT",
          strip["label_stripped_by_edit"] is True, strip["label_stripped_by_edit"])
    check("精准删声明后仍能继承原图结论（库里有原图就跑不掉）",
          strip["verdict"] == "AI_CONFIRMED", f'{strip["verdict"]}/{strip["score"]}')
    check("★ 主动删除的措辞不许说成'导出销毁'（否则等于替人开脱）",
          "导出时销毁" not in strip["note"] and "主动删除" in strip["note"],
          strip["note"][:50])

    # 反向保护：同一份图脱离图库时判不出来，就不许指控
    cold_strip = analyze(t_strip_with_editor(tsrc), "image/png", [])
    check("★ 无原图时不指控主动清除（防误判）",
          cold_strip["label_stripped_by_edit"] is False, cold_strip["label_stripped_by_edit"])

    q85 = analyze(t_jpeg(85)(tsrc), "image/jpeg", tlib)
    meta_alive = any(e["code"] not in ("DERIVED_SAME_SOURCE", "META_LOST_BY_EXPORT")
                     and e["level"] in ("hard", "strong") for e in q85["evidence"])
    check("★ JPEG 重编码一次即销毁全部元数据层",
          not meta_alive and q85["verdict"] == "AI_CONFIRMED", meta_alive)

    # 取证原文必须可逐字核对：曾经把 ASCII 元数据强行按 UTF-16LE 解码，
    # 输出「桐瑯獯潨⁰」这类"像中文但读不懂"的乱码，证据等于没有
    check("★ 取证原文必须可读（不得输出伪中文乱码）",
          any("Software" in e["detail"] or "OpenAI" in e["detail"]
              for e in strip["evidence"] + r4["evidence"]),
          [e["detail"][:40] for e in strip["evidence"]])

    print("[判定] 分类器权重封顶")
    from core.evidence import Evidence, LEVEL_WEAK
    from core.judge import judge
    v, c, s = judge([Evidence("CLASSIFIER_AI_PROB", LEVEL_WEAK, 40, "classifier", "p=1.0")])
    check("分类器独证 → 最多 AI_SUSPECTED", v == "AI_SUSPECTED" and s <= 40, f"{v}/{s}")

    # --- 接口层 ---
    print("[接口] Flask 端到端")
    os.environ["AID_DATA_DIR"] = os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "data", "_test")
    for m in [m for m in sys.modules if m.startswith(("config", "app", "api", "core", "store"))]:
        del sys.modules[m]

    from app import create_app
    c_app = create_app("selftest_app")
    c_app.config["TESTING"] = True
    client = c_app.test_client()

    resp = client.post("/api/v1/detect",
                       data={"file": (io.BytesIO(_bytes("03_gb_aigc_label.png")), "gb.png")},
                       content_type="multipart/form-data")
    j = resp.get_json()
    check("multipart 上传 → 200 + CONFIRMED",
          resp.status_code == 200 and j["verdict"] == "AI_CONFIRMED", resp.status_code)

    resp2 = client.post("/api/v1/detect", data=_bytes("02_sd_webui.png"), content_type="image/png")
    check("裸二进制上传 → 200", resp2.status_code == 200, resp2.status_code)

    cached = client.post("/api/v1/detect", data=_bytes("03_gb_aigc_label.png"), content_type="image/png")
    check("同 sha256 二次上传走缓存", cached.get_json().get("cached") is True)

    rec = client.get(f'/api/v1/record/{j["sha256"]}')
    check("按 sha256 可调取存档（申诉用）",
          rec.status_code == 200 and rec.get_json()["score"] == j["score"])

    bad = client.post("/api/v1/detect", data=b"not-an-image", content_type="text/plain")
    check("非图片 MIME → 415 拦截", bad.status_code == 415, bad.status_code)

    empty = client.post("/api/v1/detect", data=b"", content_type="image/png")
    check("空 body → 400 拦截", empty.status_code == 400, empty.status_code)

    hp = client.get("/api/v1/health")
    check("健康检查暴露探针能力", hp.status_code == 200 and "probes" in hp.get_json())

    st = client.get("/api/v1/stats")
    check("统计接口返回汇总", st.status_code == 200 and st.get_json()["total"] >= 2,
          st.get_json().get("total"))

    # 鉴权：config 是导入期快照，测试里直接改模块值（等价于改环境变量后重启）
    import config as cfg
    cfg.API_TOKEN = "secret-test"
    resp3 = client.post("/api/v1/detect", data=_bytes("05_editor_only.png"), content_type="image/png")
    check("配了 token 但没带 → 401", resp3.status_code == 401, resp3.status_code)
    resp4 = client.post("/api/v1/detect", data=_bytes("05_editor_only.png"), content_type="image/png",
                        headers={"X-Api-Token": "secret-test"})
    check("带正确 token → 200", resp4.status_code == 200, resp4.status_code)
    resp5 = client.post("/api/v1/detect", data=_bytes("05_editor_only.png"), content_type="image/png",
                        headers={"X-Api-Token": "wrong"})
    check("错误 token → 401", resp5.status_code == 401, resp5.status_code)
    cfg.API_TOKEN = ""

    # --- 水印层：锁“检测器搜索空间够不够”，不锁具体 BER 值 ---
    # 这几条一旦失守，说明同步搜索退化了——那时测出的低分是代码短板，
    # 不是水印的物理极限，整张矩阵就失去意义。
    from tools import tamper_matrix as TM
    from tools.watermark_matrix import detect, embed
    marked, _psnr = embed(_bytes("04_c2pa_ai_source.png"), 12.0)
    check("水印：未加工 64 bit 全读回", detect(marked)[0] == 0)
    for label, idx in (("JPEG q50", 6), ("裁剪 10%", 9), ("裁剪 25%", 10),
                       ("旋转 0.5°", 11), ("截图", 14)):
        ber = detect(TM.TRANSFORMS[idx][1](marked))[0]
        check(f"水印：块级+角度同步搜索能读回 {label}", ber == 0, f"BER={ber:.3f}")
    # 物理极限：0.25× 只剩 49 bit，不许悄悄变成 0（那说明阈值被放宽了）
    ber25 = detect(TM.TRANSFORMS[8][1](marked))[0]
    check(f"水印：0.25× 缩放是真实上限（BER≈0.23，非 0）", 0.1 <= ber25 <= 0.35,
          f"BER={ber25:.3f}")

    print(f"\n结果: {ok} passed, {fail} failed")
    if fail:
        return 1
    print(json.dumps(r2, ensure_ascii=False, indent=1)[:900])
    return 0


if __name__ == "__main__":
    sys.exit(main())
