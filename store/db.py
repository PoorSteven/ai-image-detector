"""识别结果落库。

为什么必须落库：客户对"判定为 AI"提出异议时，你得能证明——
识别的是哪一份字节（sha256）、什么时候、看到了什么证据、当时有没有降级。
没有这份记录的鉴定结论，在争议里等于零。

顺带当缓存：同 sha256 直接返回，重复上传同一张图不重复跑分类器（省钱）。
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone

import config

_SCHEMA = """
CREATE TABLE IF NOT EXISTS detect_record (
    sha256      TEXT PRIMARY KEY,
    verdict     TEXT NOT NULL,
    score       INTEGER NOT NULL,
    label_stripped INTEGER NOT NULL DEFAULT 0,
    mime        TEXT,
    bytes       INTEGER,
    evidence    TEXT,          -- JSON 原文，便于日后换算法回溯
    degraded    TEXT,          -- JSON
    result      TEXT,          -- 完整响应快照，申诉时原样出示
    created_at  TEXT NOT NULL,
    phash       TEXT,          -- 全图感知哈希（展示/兼容用）
    phash_c     TEXT,          -- 中心裁剪感知哈希（兼容用）
    phash_bank  TEXT,          -- JSON: 多比例裁剪哈希组，同源比对的真正依据
    derived     INTEGER NOT NULL DEFAULT 0   -- 1 = 判定为截图/二次导出副本
);
CREATE INDEX IF NOT EXISTS idx_verdict ON detect_record(verdict);
CREATE INDEX IF NOT EXISTS idx_created ON detect_record(created_at);
"""

# 老库升级：缺列就补，绝不要求用户重建（数据是申诉证据，丢了没法赔）
_MIGRATE = [
    ("phash", "TEXT"),
    ("phash_c", "TEXT"),
    ("phash_bank", "TEXT"),
    ("derived", "INTEGER NOT NULL DEFAULT 0"),
]


def _conn() -> sqlite3.Connection:
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(config.DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def init() -> None:
    with _conn() as c:
        c.executescript(_SCHEMA)
        cols = {r["name"] for r in c.execute("PRAGMA table_info(detect_record)").fetchall()}
        for name, decl in _MIGRATE:
            if name not in cols:
                c.execute(f"ALTER TABLE detect_record ADD COLUMN {name} {decl}")


def get_by_sha(sha: str) -> dict | None:
    with _conn() as c:
        row = c.execute("SELECT result FROM detect_record WHERE sha256=?", (sha,)).fetchone()
    if not row:
        return None
    data = json.loads(row["result"])
    data["cached"] = True   # 调用方应能分辨：这是缓存，不是刚算的
    return data


def candidates(limit: int = 2000) -> list[dict]:
    """同源比对的候选集：只取有指纹的**原件**记录，按时间倒序。
    2000 条全表比对是可接受的——纯整数汉明距离，几十毫秒量级。
    量级上去后换 pgvector / faiss，接口形状不变。

    `derived=0` 这个过滤条件不是优化，是防循环继承：衍生件自己的结论就是从
    原图继承来的，如果它也能当原图，第二次上传同一张截图就会命中自己，
    把一个"继承结论"当"原始证据"再继承一次——证据链自己给自己作证，等于没有证据。
    """
    with _conn() as c:
        rows = c.execute(
            "SELECT sha256,phash,phash_c,phash_bank,verdict,score,label_stripped "
            "FROM detect_record WHERE phash IS NOT NULL AND derived=0 "
            "ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["bank"] = json.loads(d.pop("phash_bank") or "[]")
        except json.JSONDecodeError:
            d["bank"] = []
        out.append(d)
    return out


def library_version() -> str:
    """候选集的内容指纹，用来判断"图库有没有变过"。

    不能存一个自增计数器：库被清、记录被删、进程重启后计数器对不上，
    缓存就会在该失效的时候命中、该命中时失效。按候选集内容算哈希，
    事实变了版本自然变，事实没变就稳定。
    """
    h, n = hashlib.sha256(), 0
    for c in candidates():
        h.update((c["sha256"] or "").encode())
        h.update((c.get("verdict") or "").encode())
        n += 1
    return f"{n}:{h.hexdigest()[:16]}"


def save(result: dict) -> None:
    now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    fpv = result.get("fingerprint") or {}
    with _conn() as c:
        c.execute(
            "INSERT INTO detect_record (sha256,verdict,score,label_stripped,mime,bytes,"
            "evidence,degraded,result,created_at,phash,phash_c,phash_bank,derived) "
             "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
             "ON CONFLICT(sha256) DO UPDATE SET "
             "verdict=excluded.verdict, score=excluded.score, "
             # result 快照必须一起更新。只更新汇总列的话，缓存会一直吐出
             # 首次入库时的旧结论和旧 library_version，重算等于白算。
             # 注意不更新 created_at：它是"首次见到这张图"的时间，
             # 申诉取证时比"最后一次重算时间"更有用，不能被覆盖。
             "evidence=excluded.evidence, degraded=excluded.degraded, "
             "result=excluded.result, "
             "phash=excluded.phash, phash_c=excluded.phash_c, "
             "phash_bank=excluded.phash_bank, derived=excluded.derived",
            (result["sha256"], result["verdict"], result["score"],
             int(result["label_stripped"]), result["mime"], result["bytes"],
             json.dumps(result["evidence"], ensure_ascii=False),
             json.dumps(result["degraded"], ensure_ascii=False),
             json.dumps(result, ensure_ascii=False), now,
             fpv.get("phash"), fpv.get("phash_c"),
             json.dumps(fpv.get("bank") or [], ensure_ascii=False),
             int(result.get("derived", False)),
             ),
        )


def stats() -> dict:
    with _conn() as c:
        rows = c.execute(
            "SELECT verdict, COUNT(*) n FROM detect_record GROUP BY verdict").fetchall()
        total = c.execute("SELECT COUNT(*) n FROM detect_record").fetchone()["n"]
    return {"total": total, "by_verdict": {r["verdict"]: r["n"] for r in rows}}


def recent(limit: int = 30) -> list[dict]:
    with _conn() as c:
        rows = c.execute(
            "SELECT sha256,verdict,score,label_stripped,mime,bytes,created_at "
            "FROM detect_record ORDER BY created_at DESC LIMIT ?", (min(limit, 200),)).fetchall()
    return [dict(r) for r in rows]
