#!/usr/bin/env python3
"""把已有账号导入 sentinel-rs 的 accounts 表。

支持 CSV / TSV / JSONL，按邮箱 upsert。字段白名单固定，不认识的列直接忽略并汇总提示；
`discounts_json` 这类由控制台维护的列一律不接受外部输入（写坏了会让 /api/summary 500）。

默认 dry-run，只报告将要新增/更新多少条；加 --apply 才真正写库。

    python tools/import_accounts.py accounts.csv                 # 预演
    python tools/import_accounts.py accounts.csv --apply         # 落库
    python tools/import_accounts.py accounts.jsonl --db data/x.db --apply

CSV 表头（顺序随意，缺列按默认值处理，多余的列忽略）：

    email,access_token,totp_secret,password,cookies,status
    a@b.com,eyJhbGci...,JBSWY3DPEHPK3PXP,hunter2,,

email 必填且唯一；其余留空即用默认值。哪些字段必须给你先看 README 的「导入账号」一节。
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sqlite3
import sys
import time

DEFAULT_DB = os.environ.get(
    "SENTINEL_DB_PATH",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "sentinel-rs.db"),
)

# 导入允许写的列：都在 accounts 表里，且不包含控制台/接口维护的派生列
WRITABLE = ("email", "password", "access_token", "totp_secret", "cookies", "status", "created_at", "updated_at")

# 表头别名 → 列名（大小写/下划线不敏感）
ALIASES = {
    "email": "email", "mail": "email", "邮箱": "email", "account": "email",
    "password": "password", "pass": "password", "pwd": "password", "密码": "password",
    "access_token": "access_token", "token": "access_token", "accesstoken": "access_token",
    "bearer": "access_token", "at": "access_token", "令牌": "access_token",
    "totp_secret": "totp_secret", "totp": "totp_secret", "secret": "totp_secret",
    "2fa": "totp_secret", "2fasecret": "totp_secret", "totpsecret": "totp_secret",
    "cookies": "cookies", "cookie": "cookies",
    "status": "status", "状态": "status",
    "created_at": "created_at", "createdat": "created_at", "创建时间": "created_at",
    "updated_at": "updated_at", "updatedat": "updated_at",
}

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
TOTP_RE = re.compile(r"^[A-Z2-7]{16,64}$")


def norm_key(key: str) -> str:
    k = (key or "").strip().lower().replace("-", "_").replace(" ", "")
    return ALIASES.get(k, ALIASES.get(k.replace("_", ""), ""))


def load_rows(path: str, cols: str = "") -> tuple[list[dict], list[str]]:
    """读 CSV / TSV / JSONL，返回 (行列表, 列名列表)。

    给了 `cols`（如 `email,password,access_token`）就按位置解释，文件不带表头。
    """
    with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        text = fh.read()
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        rows, cols = [], []
        for i, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as err:
                raise SystemExit(f"第 {i} 行不是合法 JSON：{err}")
            if not isinstance(obj, dict):
                raise SystemExit(f"第 {i} 行不是 JSON 对象")
            rows.append(obj)
            cols += [k for k in obj if k not in cols]
        return rows, cols

    sample = stripped.splitlines()[0] if stripped else ""
    delimiter = "\t" if sample.count("\t") > sample.count(",") else ","
    if cols.strip():
        names = [c.strip() for c in cols.split(",") if c.strip()]
        reader = csv.reader(io.StringIO(text), delimiter=delimiter)
        rows = []
        for fields in reader:
            if not any(f.strip() for f in fields):
                continue
            rows.append({names[i]: fields[i] for i in range(min(len(names), len(fields)))})
        return rows, names
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    rows = [dict(r) for r in reader]
    return rows, list(reader.fieldnames or [])


def clean(value) -> str:
    return "" if value is None else str(value).strip()


def as_ts(value) -> int:
    """时间列：空 → 0（后面按 now 补）；纯数字当 unix 秒；ISO 字符串转秒。"""
    text = clean(value)
    if not text:
        return 0
    if text.isdigit():
        return int(text)
    from datetime import datetime

    try:
        return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return 0


def build_row(raw: dict, mapped: dict[str, str]) -> tuple[dict | None, str]:
    """原始行 → 规范行；不合法返回 (None, 原因)。"""
    row = {}
    for key, value in raw.items():
        col = mapped.get(key)
        if col:
            row[col] = clean(value)

    email = (row.get("email") or "").lower()
    if not EMAIL_RE.match(email):
        return None, f"邮箱不合法：{row.get('email')!r}"
    row["email"] = email

    token = row.get("access_token", "")
    if token.lower().startswith("bearer "):
        row["access_token"] = token[7:].strip()

    totp = (row.get("totp_secret") or "").upper().replace(" ", "").rstrip("=")
    if totp:
        if not TOTP_RE.match(totp):
            return None, f"totp_secret 不是合法 base32：{totp[:8]}…"
        row["totp_secret"] = totp

    given_status = row.get("status") or ""
    status = given_status
    if not status:
        # 有 token 才算注册完成；没 token 记成可 repair 的状态
        status = "registered" if row.get("access_token") else "registered_no_token"
    row["status"] = status
    # 文件没给 status 就不许改库里已有的 status（别把 pending_otp 降级成 registered）
    row["_status_explicit"] = bool(given_status)

    now = int(time.time())
    row["created_at"] = as_ts(row.get("created_at")) or now
    row["updated_at"] = as_ts(row.get("updated_at")) or now
    return row, ""


def main() -> int:
    ap = argparse.ArgumentParser(description="导入已有账号到 sentinel-rs accounts 表")
    ap.add_argument("file", help="CSV / TSV / JSONL 文件")
    ap.add_argument("--db", default=DEFAULT_DB, help=f"SQLite 路径（默认 {DEFAULT_DB}）")
    ap.add_argument("--apply", action="store_true", help="真正写库（默认只预演）")
    ap.add_argument("--cols", default="", help="无表头文件按位置解释，如 email,password,access_token")
    args = ap.parse_args()

    if not os.path.exists(args.file):
        raise SystemExit(f"文件不存在：{args.file}")
    if not os.path.exists(args.db):
        raise SystemExit(f"数据库不存在：{args.db}（先用控制台或 sentinel-rs 初始化）")

    rows, columns = load_rows(args.file, args.cols)
    if not rows:
        raise SystemExit("文件里没有数据行")

    mapped = {col: norm_key(col) for col in columns}
    unknown = [col for col, target in mapped.items() if not target]
    if unknown:
        print(f"[warn] 忽略未识别列：{', '.join(unknown)}")
    if "email" not in mapped.values():
        raise SystemExit("缺少 email 列（表头需要 email 或 mail）")
    if "access_token" not in mapped.values():
        print("[warn] 没有 access_token 列：导入后账号无法刷新套餐，只能靠 repair 补")

    good, bad = [], []
    for idx, raw in enumerate(rows, 2):
        row, reason = build_row(raw, mapped)
        if row is None:
            bad.append((idx, reason))
        else:
            good.append(row)
    # 同一文件里重复的邮箱只留最后一条，避免自己和自己冲突
    deduped, seen = [], set()
    for row in reversed(good):
        if row["email"] in seen:
            continue
        seen.add(row["email"])
        deduped.append(row)
    deduped.reverse()
    dupes = len(good) - len(deduped)

    print(f"[read] {args.file}: {len(rows)} 行，可用 {len(deduped)} 条"
          + (f"，文件内重复邮箱去掉 {dupes} 条" if dupes else ""))
    for idx, reason in bad[:10]:
        print(f"[skip] 第 {idx} 行：{reason}")
    if len(bad) > 10:
        print(f"[skip] … 另外 {len(bad) - 10} 行被跳过")
    if not deduped:
        raise SystemExit("没有可导入的行")

    conn = sqlite3.connect(args.db, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 15000")
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(accounts)")}
    missing = [c for c in ("email", "status") if c not in cols]
    if missing:
        conn.close()
        raise SystemExit(f"accounts 表缺列 {missing}，先让控制台/CLI 建表")

    existing = {r["email"] for r in conn.execute("SELECT email FROM accounts")}
    new = [r for r in deduped if r["email"] not in existing]
    upd = [r for r in deduped if r["email"] in existing]
    with_token = sum(1 for r in deduped if r.get("access_token"))
    with_totp = sum(1 for r in deduped if r.get("totp_secret"))
    print(f"[plan] 新增 {len(new)} 条，更新 {len(upd)} 条"
          f"（带 token {with_token}，带 2FA {with_totp}）")
    if upd:
        print(f"[plan] 更新的邮箱：{', '.join(r['email'] for r in upd[:5])}"
              + (" …" if len(upd) > 5 else ""))

    if not args.apply:
        print("[dry-run] 没写库。确认无误后加 --apply")
        conn.close()
        return 0

    # 空值不覆盖库里的旧值：导入表少一列不会把已有 token / 2FA 擦掉；
    # created_at 只在新增时写（它是这一行的出生时间，不该被重导入改掉）；
    # status 只在文件里显式给了 status 列时才更新。
    insert_cols = ("email", "password", "access_token", "totp_secret", "cookies",
                   "status", "created_at", "updated_at")
    upsert_cols = ("password", "access_token", "totp_secret", "cookies", "updated_at")
    sql = (
        f"INSERT INTO accounts ({', '.join(insert_cols)}) "
        f"VALUES ({', '.join('?' * len(insert_cols))}) "
        f"ON CONFLICT(email) DO UPDATE SET "
        + ", ".join(
            f"{c} = COALESCE(NULLIF(excluded.{c}, ''), accounts.{c})"
            if c != "updated_at" else
            "updated_at = MAX(accounts.updated_at, excluded.updated_at)"
            for c in upsert_cols
        )
    )
    status_explicit = "status" in mapped.values()
    written = 0
    try:
        conn.execute("BEGIN IMMEDIATE")
        for row in deduped:
            now = int(time.time())
            conn.execute(
                sql,
                (
                    row["email"],
                    row.get("password", ""),
                    row.get("access_token", ""),
                    row.get("totp_secret", ""),
                    row.get("cookies", ""),
                    row["status"],
                    row["created_at"] or now,
                    row["updated_at"] or now,
                ),
            )
            if status_explicit and row.get("_status_explicit"):
                conn.execute(
                    "UPDATE accounts SET status = ? WHERE email = ?", (row["status"], row["email"])
                )
            written += 1
        conn.commit()
    except Exception as err:
        conn.rollback()
        conn.close()
        raise SystemExit(f"写库失败，已回滚：{type(err).__name__}: {err}")
    conn.close()
    print(f"[done] 已写入 {written} 条（新增 {len(new)} / 更新 {len(upd)}）")
    print("[next] 打开控制台点「刷新套餐」把 plan / 优惠补齐，或用 "
          "sentinel-rs 2fa 给缺 2FA 的号补绑")
    return 0


if __name__ == "__main__":
    sys.exit(main())
