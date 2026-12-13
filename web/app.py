#!/usr/bin/env python3
"""sentinel-rs 控制台后端。

职责：
* 首页统计：账号数量 / 试用数量 / 停用数量
* 账号池：套餐刷新、启停账号
* 邮箱池（mail.txt）、代理池（SQLite）配置
* 注册页：提交固定邮箱（email----code_url）和注册参数，自动使用代理池，后台调用
  `sentinel-rs register`，通过任务接口回传实时日志

零第三方依赖：stdlib http.server + sqlite3 + subprocess + urllib。
"""
from __future__ import annotations

import argparse
import base64
import gzip
import json
import os
import random
import re
import shutil
import signal
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(ROOT)
DB_PATH = os.environ.get("SENTINEL_DB_PATH", os.path.join(BASE_DIR, "data", "sentinel-rs.db"))
MAIL_FILE = os.environ.get("MAIL_FILE", os.path.join(BASE_DIR, "mail.txt"))
PROXY_FILE = os.environ.get("PROXY_FILE", os.path.join(BASE_DIR, "proxy.txt"))
SENTINEL_WORKDIR = os.environ.get("SENTINEL_WORKDIR") or BASE_DIR

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
)
PLAN_URL = "https://chatgpt.com/backend-api/accounts/check/v4-2023-04-27"
# 套餐查询单次请求超时（秒）。代理池里挂掉的出口会让一个号白等 30s，批量刷新直接失控。
PLAN_TIMEOUT = 15
# 单号刷新是同步接口，服务端总预算必须小于前端等待上限（web/index.html 的
# REFRESH_TIMEOUT_MS = 60000）：浏览器先断的话服务端算完也没人收，只能刷一屏
# ConnectionAbortedError。改这个值要同步改前端常量。
SINGLE_REFRESH_BUDGET = 40
# access_token 只有 10 天有效期，session cookie 有 3 个月：401 时拿 cookie 换新 at。
SESSION_URL = "https://chatgpt.com/api/auth/session"
COOKIE_RENEW_ATTEMPTS = 3
# 建连接固定成本（上行 CONNECT + TLS ClientHello ≈1.8 KB，下行 ServerHello+证书链 ≈4.8 KB）。
# 数字来自本地计数中继实测原始 TLS 字节，不是估算：见 README「套餐刷新的流量开销」。
TLS_OVERHEAD_BYTES = 6600

MAX_LOG_LINES = 600
JOBS: dict[str, dict] = {}
JOBS_LOCK = threading.Lock()
ACTIVE_JOB_ID: str | None = None


class BadRequest(Exception):
    """请求参数错误。"""


class Conflict(Exception):
    """已有注册任务在运行。"""


class RefreshError(Exception):
    """套餐查询失败：带稳定的 code、回给浏览器的 HTTP 状态和上游原文。

    `retryable` 决定还要不要换下一条代理：token 被拒（401/403/404）换代理没用，
    网络错误 / 5xx 换一条可能就好了。
    """

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int = 502,
        detail: str = "",
        http_status: int = 0,
        retryable: bool = True,
    ):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.detail = detail
        self.http_status = http_status
        self.retryable = retryable


# ─────────────────────────── SQLite ───────────────────────────

def table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
    ).fetchone()
    return row is not None


def db() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS proxy_pool (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            line            TEXT NOT NULL UNIQUE,
            enabled         INTEGER NOT NULL DEFAULT 1,
            note            TEXT NOT NULL DEFAULT '',
            last_status     TEXT NOT NULL DEFAULT '',
            last_checked_at INTEGER NOT NULL DEFAULT 0,
            created_at      INTEGER NOT NULL DEFAULT 0
        );
        """
    )
    # 老库补列（与 Rust store.rs 对齐）；控制台额外维护 disabled 列。
    if table_exists(conn, "accounts"):
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(accounts)")}
        for name, ddl in [
            ("plan_type", "TEXT NOT NULL DEFAULT ''"),
            ("plan_display", "TEXT NOT NULL DEFAULT ''"),
            ("is_trial", "INTEGER NOT NULL DEFAULT 0"),
            ("trial_state", "TEXT NOT NULL DEFAULT ''"),
            ("eligible_new_user", "INTEGER NOT NULL DEFAULT 0"),
            ("has_discount", "INTEGER NOT NULL DEFAULT 0"),
            ("discount_summary", "TEXT NOT NULL DEFAULT ''"),
            ("discounts_json", "TEXT NOT NULL DEFAULT ''"),
            ("plan_updated_at", "INTEGER NOT NULL DEFAULT 0"),
            ("disabled", "INTEGER NOT NULL DEFAULT 0"),
        ]:
            if name not in cols:
                conn.execute(f"ALTER TABLE accounts ADD COLUMN {name} {ddl}")
    conn.commit()
    return conn


def seed_proxies_from_file(conn: sqlite3.Connection) -> None:
    """库里代理池为空时，把 proxy.txt 导进去（只导一次）。"""
    count = conn.execute("SELECT COUNT(*) FROM proxy_pool").fetchone()[0]
    if count or not os.path.exists(PROXY_FILE):
        return
    added = 0
    with open(PROXY_FILE, "r", encoding="utf-8-sig", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            cur = conn.execute(
                "INSERT INTO proxy_pool (line, enabled, created_at) VALUES (?, 1, strftime('%s','now'))"
                " ON CONFLICT(line) DO NOTHING",
                (line,),
            )
            added += cur.rowcount
    conn.commit()
    if added:
        print(f"[console] 已从 {PROXY_FILE} 导入 {added} 条代理", flush=True)


# ─────────────────────────── 读取 ───────────────────────────

def mask(value: str, keep: int = 6) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    if len(value) <= keep:
        return "*" * len(value)
    return value[:2] + "*" * 6 + value[-keep:]


def parse_proxy_line(line: str) -> dict:
    """解析控制台展示用的代理行，兼容 host:port、host:port:user:pass 和 URL。"""
    line = (line or "").strip()
    if not line:
        return {"host": "", "port": "", "session": "", "user_label": "", "valid": False}

    if "://" in line:
        try:
            parsed = urlparse(line)
        except ValueError:
            return {"host": "", "port": "", "session": "", "user_label": "", "valid": False}
        if parsed.scheme not in ("http", "https", "socks5", "socks5h") or not parsed.hostname:
            return {"host": "", "port": "", "session": "", "user_label": "", "valid": False}
        port = ""
        try:
            port = str(parsed.port or "")
        except ValueError:
            return {"host": "", "port": "", "session": "", "user_label": "", "valid": False}
        user = parsed.username or ""
        session = ""
        segs = user.split("-")
        for i, seg in enumerate(segs):
            if seg == "session" and i + 1 < len(segs):
                session = segs[i + 1]
        return {
            "host": parsed.hostname,
            "port": port,
            "session": session,
            "user_label": "-".join(segs[:2]) if len(segs) >= 2 else user,
            "valid": True,
        }

    parts = line.split(":")
    if len(parts) == 4:
        host, port, user, _pwd = parts
    elif len(parts) == 2:
        host, port, user = parts[0], parts[1], ""
    else:
        return {"host": "", "port": "", "session": "", "user_label": "", "valid": False}
    if not host or not port.isdigit():
        return {"host": "", "port": "", "session": "", "user_label": "", "valid": False}
    session = ""
    segs = user.split("-")
    for i, seg in enumerate(segs):
        if seg == "session" and i + 1 < len(segs):
            session = segs[i + 1]
    user_label = "-".join(segs[:2]) if len(segs) >= 2 else user
    return {"host": host, "port": port, "session": session, "user_label": user_label, "valid": True}


def read_accounts(conn: sqlite3.Connection) -> list[dict]:
    if not table_exists(conn, "accounts"):
        return []
    rows = conn.execute(
        "select id,email,status,access_token,totp_secret,plan_type,plan_display,"
        "is_trial,trial_state,eligible_new_user,has_discount,discount_summary,discounts_json,"
        "plan_updated_at,created_at,disabled from accounts order by id"
    ).fetchall()
    out = []
    for r in rows:
        out.append(
            {
                "id": r["id"],
                "email": r["email"],
                "status": r["status"],
                "has_token": bool((r["access_token"] or "").strip()),
                "token_masked": mask(r["access_token"] or ""),
                "has_totp": bool((r["totp_secret"] or "").strip()),
                "totp_masked": mask(r["totp_secret"] or ""),
                "plan_type": r["plan_type"] or "",
                "plan_display": r["plan_display"] or "",
                "is_trial": bool(r["is_trial"]),
                "trial_state": r["trial_state"] or "",
                "eligible_new_user": bool(r["eligible_new_user"]),
                "has_discount": bool(r["has_discount"]),
                "discount_summary": r["discount_summary"] or "",
                "discounts": load_discounts(r["discounts_json"]),
                "plan_updated_at": r["plan_updated_at"] or 0,
                "created_at": r["created_at"] or 0,
                "disabled": bool(r["disabled"]),
            }
        )
    return out


def read_mail() -> list[dict]:
    items = []
    if not os.path.exists(MAIL_FILE):
        return items
    with open(MAIL_FILE, "r", encoding="utf-8-sig", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            email, _, code_url = line.partition("----")
            items.append(
                {
                    "email": email.strip(),
                    "code_url": code_url.split("?", 1)[0],
                    "has_key": "api_key=" in code_url,
                }
            )
    return items


def read_proxies(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "select id,line,enabled,note,last_status,last_checked_at,created_at "
        "from proxy_pool order by id"
    ).fetchall()
    out = []
    for r in rows:
        info = parse_proxy_line(r["line"])
        out.append(
            {
                "id": r["id"],
                "host": info["host"],
                "port": info["port"],
                "session": info["session"],
                "user_label": info["user_label"],
                "valid": info["valid"],
                "enabled": bool(r["enabled"]),
                "note": r["note"] or "",
                "last_status": r["last_status"] or "",
            }
        )
    return out


# ─────────────────────────── 套餐 ───────────────────────────

def proxy_url(line: str) -> str:
    """代理池行 → urllib 用的代理 URL。"""
    line = line.strip()
    if "://" in line:
        return line
    parts = line.split(":")
    if len(parts) == 4:
        host, port, user, pwd = parts
        return f"http://{user}:{pwd}@{host}:{port}"
    if len(parts) == 2:
        return f"http://{parts[0]}:{parts[1]}"
    return line


def proxy_label(line: str) -> str:
    info = parse_proxy_line(line)
    return f'{info["host"]}:{info["port"]}/{info["session"]}' if info["valid"] else line[:24]


# ─────────────────────────── 优惠解析 ───────────────────────────
#
# `eligible_promo_campaigns` 的真实形态（accounts/check 实测）：
#   {"plus": {"id": "plus-1-month-50-pct-off",
#             "metadata": {"title": "Get a 50% discount on Plus for 1 month",
#                          "discount": {"percentage": 50},
#                          "duration": {"num_periods": 1, "period": "month"},
#                          "promotion_type_label": "1-month 50% off", ...},
#             "offer_eligibility_expires_at": null}}
# 外层 key（plus / go）只是计划名，真正的活动 id 在 value.id 里；
# 折扣和时长优先读 metadata，只有 id 里才有的信息（如 plan）才回落到 id 解析。
CAMPAIGN_RE = re.compile(r"^(?P<plan>[a-z]+)-(?P<n>\d+)-month(?:s)?-(?P<off>\d+)-pct-off$")
PLAN_LABEL = {
    "plus": "Plus", "pro": "Pro", "go": "Go",
    "team": "Team", "business": "Business", "prolite": "Pro Lite",
}


def _as_int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _compact(value) -> str:
    """非预期结构原样压成一行，不截断（过长由前端 CSS 省略）。"""
    try:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return str(value)


def _epoch(value) -> int:
    """`offer_eligibility_expires_at` 可能是 unix 秒、ISO 字符串或 null。"""
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str) and value.strip():
        text = value.strip().replace("Z", "+00:00")
        try:
            return int(datetime.fromisoformat(text).timestamp())
        except ValueError:
            return 0
    return 0


def parse_campaign(cid: str, value=None) -> dict:
    """一个促销活动 → {plan, months, percent_off, label, ...}。

    `value` 是接口给的 campaign 对象（含 `metadata`），也兼容扁平的旧结构。
    """
    value = value if isinstance(value, dict) else {}
    meta = value.get("metadata") if isinstance(value.get("metadata"), dict) else value

    plan_key, months, percent = "", 0, 0
    match = CAMPAIGN_RE.match(cid or "")
    if match:
        plan_key = match["plan"]
        months = int(match["n"])
        percent = int(match["off"])

    # 计划名：id 里没有就看外层 key / plan_name / plan_type_change
    if not plan_key:
        plan_name = str(meta.get("plan_name") or "").lower()
        for key, label in PLAN_LABEL.items():
            if plan_name.startswith("chatgpt" + key) or plan_name == key:
                plan_key = key
                break
    plan_label = PLAN_LABEL.get(plan_key, plan_key.capitalize()) if plan_key else ""

    # 折扣：metadata.discount.percentage 是接口权威值
    discount = meta.get("discount") if isinstance(meta.get("discount"), dict) else {}
    percent = _as_int(discount.get("percentage")) or _as_int(meta.get("percent_off")) or percent

    # 时长：metadata.duration = {num_periods, period}
    duration = meta.get("duration") if isinstance(meta.get("duration"), dict) else {}
    periods = _as_int(duration.get("num_periods"))
    period = str(duration.get("period") or "").lower()
    if periods:
        months = periods * (12 if period.startswith("year") else 1)

    title = meta.get("title") or meta.get("summary") or ""
    expires_at = _epoch(value.get("offer_eligibility_expires_at") or meta.get("expires_at"))

    # 展示文案：id 解析出来的中文最短最直观；没有 id 结构才用接口文案
    if plan_label and months and percent >= 100:
        label = f"{plan_label} {months}个月 免费"
    elif plan_label and months and percent:
        label = f"{plan_label} {months}个月 -{percent}%"
    elif plan_label and percent >= 100:
        label = f"{plan_label} 免费"
    elif plan_label and percent:
        label = f"{plan_label} -{percent}%"
    else:
        label = str(meta.get("promotion_type_label") or title or cid or "优惠")

    plan_type_change = meta.get("plan_type_change") if isinstance(meta.get("plan_type_change"), dict) else {}

    return {
        "kind": "campaign",
        "id": cid or "",
        "plan": plan_label,
        "months": months,
        "percent_off": percent,
        "title": str(title),
        "promotion": str(meta.get("promotion_type") or ""),
        "processor": str(meta.get("processor") or ""),
        "plan_change": str(plan_type_change.get("to_plan_type") or ""),
        "expires_at": expires_at,
        "label": label,
    }


def extract_discounts(entry: dict, account: dict, entitlement: dict) -> list[dict]:
    """把各处的优惠信号归一成同一个列表，同 id 只留一条。"""
    items: list[dict] = []
    seen: set[tuple] = set()

    def add(item: dict) -> None:
        key = (item.get("kind"), item.get("id") or item["label"])
        if key in seen:
            return
        seen.add(key)
        items.append(item)

    def opaque(kind: str, value, cid: str) -> dict:
        item = parse_campaign(cid, value) if cid else {
            "kind": kind, "id": "", "plan": "", "months": 0,
            "percent_off": 0, "expires_at": 0, "label": _compact(value),
        }
        item["kind"] = kind
        return item

    # 1) 可用促销活动：外层 key 是计划名，真活动 id 在 value.id / metadata.promo_campaign_id
    campaigns = entry.get("eligible_promo_campaigns") or {}
    if isinstance(campaigns, dict):
        for key, value in campaigns.items():
            meta = value if isinstance(value, dict) else {}
            inner = meta.get("metadata") if isinstance(meta.get("metadata"), dict) else meta
            cid = str(meta.get("id") or inner.get("promo_campaign_id") or inner.get("id") or "")
            if not cid and isinstance(value, str):
                cid = value
            if not cid and "-" in str(key):
                # 只有 key 本身长得像 campaign id 时才当 id 用（实测 key 是 plus / go）
                cid = str(key)
            add(parse_campaign(cid, value if isinstance(value, dict) else {"id": cid}))
    elif isinstance(campaigns, list):
        for value in campaigns:
            meta = value if isinstance(value, dict) else {}
            inner = meta.get("metadata") if isinstance(meta.get("metadata"), dict) else meta
            cid = str(meta.get("id") or inner.get("promo_campaign_id") or inner.get("id") or "")
            add(parse_campaign(cid, value))

    # 2) 已应用的折扣
    for applied in entitlement.get("applied_discounts") or []:
        meta = applied if isinstance(applied, dict) else {}
        cid = str(
            meta.get("promo_campaign_id") or meta.get("campaign_id")
            or meta.get("coupon_id") or meta.get("id") or ""
        )
        add(opaque("applied", meta or applied, cid))

    # 3) entitlement.discount
    discount = entitlement.get("discount")
    if isinstance(discount, dict) and discount:
        cid = str(discount.get("promo_campaign_id") or discount.get("campaign_id") or discount.get("id") or "")
        add(opaque("discount", discount, cid))
    elif discount:
        add({"kind": "discount", "id": "", "plan": "", "months": 0,
             "percent_off": 0, "expires_at": 0, "label": f"折扣 {discount}"})

    # 4) account.promo_data
    promo = account.get("promo_data") or {}
    if isinstance(promo, dict) and promo:
        cid = str(
            promo.get("promo_campaign_id") or promo.get("campaign_id")
            or promo.get("coupon") or promo.get("id") or ""
        )
        add(opaque("coupon", promo, cid))

    # 5) 免费试用（也是一种优惠，单独 kind，前端单独上色）
    if entitlement.get("trial") not in (None, {}, []):
        add({"kind": "trial", "id": "", "plan": "", "months": 0,
             "percent_off": 0, "expires_at": 0, "label": "免费试用"})

    # 折扣力度大的排前面，同力度时时长大的排前面
    items.sort(key=lambda i: (-_as_int(i.get("percent_off")), -_as_int(i.get("months")), str(i.get("label"))))
    return items


def load_discounts(raw: str) -> list[dict]:
    """`discounts_json` → 列表。库里存的是本进程写进去的 JSON，格式坏了要报出来。"""
    items = json.loads(raw or "[]")
    if not isinstance(items, list):
        raise ValueError(f"discounts_json 不是数组: {str(raw)[:40]!r}")
    return items


def _http_body_text(err: urllib.error.HTTPError, limit: int = 300) -> str:
    """上游错误响应原文：`token_revoked` / `detail` 这类信息全在 body 里。"""
    try:
        raw = err.read() or b""
    except Exception:
        return ""
    return raw.decode("utf-8", "replace").strip()[:limit]


def _http_failure(err: urllib.error.HTTPError) -> RefreshError:
    code = int(err.code)
    detail = _http_body_text(err)
    if code in (401, 403, 404):
        return RefreshError(
            "token_rejected",
            f"上游拒绝了这个 token（HTTP {code}）",
            status=409,
            detail=detail,
            http_status=code,
            retryable=False,
        )
    if code == 429:
        return RefreshError(
            "upstream_rate_limited", "上游限流（HTTP 429）",
            status=502, detail=detail, http_status=code,
        )
    return RefreshError(
        "upstream_error", f"上游返回 HTTP {code}",
        status=502, detail=detail, http_status=code,
    )


def fetch_plan(token: str, proxy: str, timeout: float = PLAN_TIMEOUT) -> dict:
    """查套餐。`proxy` 必填——不发直连请求。失败统一抛 [`RefreshError`]。"""
    if not proxy:
        raise RuntimeError("未提供代理（拒绝直连）")
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy})
    )
    req_headers = {
        "authorization": "Bearer " + token,
        "accept": "application/json",
        "accept-encoding": "gzip",
        "user-agent": UA,
        "referer": "https://chatgpt.com/",
    }
    req = urllib.request.Request(PLAN_URL, headers=req_headers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            encoding = (resp.headers.get("content-encoding") or "").lower()
            body_bytes = len(raw)
            resp_bytes = body_bytes + 64 + sum(
                len(k) + len(v) + 4 for k, v in resp.headers.items()
            )
            if "gzip" in encoding:
                raw = gzip.decompress(raw)
            data = json.loads(raw.decode())
    except urllib.error.HTTPError as err:
        raise _http_failure(err) from err
    except (UnicodeDecodeError, json.JSONDecodeError, gzip.BadGzipFile, EOFError) as err:
        raise RefreshError(
            "upstream_payload",
            "上游返回的不是 JSON（可能被代理/网关替换成了错误页）",
            status=502,
            detail=f"{type(err).__name__}: {err}",
        ) from err
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        reason = getattr(err, "reason", err)
        raise RefreshError(
            "proxy_unreachable",
            f"代理出口不可用：{reason}",
            status=502,
            detail=str(reason),
        ) from err
    if not isinstance(data, dict):
        raise RefreshError(
            "upstream_payload",
            "上游返回的 JSON 不是对象",
            status=502,
            detail=_compact(data)[:300],
        )

    # 本次消耗：请求行 + 请求头（token 占约 2 KB）+ 响应头 + gzip 体 + 建连接（CONNECT+TLS 握手）
    request_bytes = (
        len("GET " + PLAN_URL + " HTTP/1.1\r\n")
        + sum(len(k) + len(v) + 4 for k, v in req_headers.items())
        + 2
    )

    accounts = data.get("accounts") or {}
    entry = None
    for key, value in accounts.items():
        if key != "default":
            entry = value
            break
    if entry is None:
        entry = accounts.get("default") or {}

    account = entry.get("account") or {}
    entitlement = entry.get("entitlement") or {}
    trial = entitlement.get("trial")

    # 真优惠只认这几个信号：促销活动、已应用折扣、折扣对象、促销数据、试用。
    # 全部归一成 discounts 列表，前端直接渲染 chip，不用再解析字符串。
    discounts = extract_discounts(entry, account, entitlement)

    return {
        "plan_type": account.get("plan_type") or "",
        "plan_display": account.get("plan_display_name") or account.get("plan_type") or "",
        "is_trial": bool(account.get("is_trial")),
        "trial_state": "" if account.get("trial_state") is None else str(account.get("trial_state")),
        "eligible_new_user": bool(entry.get("is_eligible_for_yearly_plus_new_user_subscription")),
        "has_active_subscription": bool(entitlement.get("has_active_subscription")),
        "trial_present": trial not in (None, {}, []),
        "has_discount": bool(discounts),
        "discount_summary": " | ".join(str(d["label"]) for d in discounts),
        "discounts": discounts,
        "body_bytes": body_bytes,
        "resp_bytes": resp_bytes,
        "request_bytes": request_bytes,
        # 一次查询的真实开销：双向字节 + 建连接固定成本（取值见 TLS_OVERHEAD_BYTES 注释）
        "cost_bytes": request_bytes + resp_bytes + TLS_OVERHEAD_BYTES,
    }


# ─────────────────────────── 注册任务 ───────────────────────────

def _split_lines(raw) -> list[str]:
    if not isinstance(raw, str):
        return []
    return [
        line.strip()
        for line in raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        if line.strip() and not line.strip().startswith("#")
    ]


def _valid_mail_entry(line: str) -> bool:
    email, sep, code_url = line.partition("----")
    if not sep or "@" not in email.strip():
        return False
    try:
        parsed = urlparse(code_url.strip())
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.hostname)


def _enabled_proxy_count() -> int:
    """返回控制台代理池里启用且格式有效的代理数量。"""
    try:
        conn = db()
        rows = conn.execute("select line from proxy_pool where enabled = 1").fetchall()
        conn.close()
        return sum(1 for row in rows if parse_proxy_line(row["line"])["valid"])
    except Exception:
        return 0


def _is_loopback_http(code_url: str) -> bool:
    try:
        parsed = urlparse(code_url)
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    return parsed.scheme == "http" and (
        host == "localhost" or host == "::1" or host == "127.0.0.1" or host.startswith("127.")
    )


def _resolve_sentinel_bin() -> str:
    raw = (os.environ.get("SENTINEL_BIN") or "").strip()
    if raw:
        candidate = raw if os.path.isabs(raw) else os.path.join(BASE_DIR, raw)
        candidate = os.path.abspath(candidate)
        if os.path.isfile(candidate):
            return candidate
        found = shutil.which(raw)
        if found:
            return found
        raise RuntimeError(f"SENTINEL_BIN 指向的可执行文件不存在：{raw}")

    exe = "sentinel-rs.exe" if os.name == "nt" else "sentinel-rs"
    for candidate in (
        os.path.join(BASE_DIR, "target", "release", exe),
        os.path.join(BASE_DIR, "target", "debug", exe),
    ):
        if os.path.isfile(candidate):
            return candidate
    found = shutil.which("sentinel-rs")
    if found:
        return found
    raise RuntimeError(
        "找不到 sentinel-rs 可执行文件；本地请先运行 build.ps1，"
        "或设置 SENTINEL_BIN 指向二进制路径"
    )


def _build_registration(body: dict) -> tuple[list[str], dict, dict]:
    mode = str(body.get("mode") or "dry-run").strip().lower()
    if mode not in ("dry-run", "preflight", "live"):
        raise BadRequest("mode 只能是 dry-run / preflight / live")

    try:
        count = int(body.get("count") or 1)
        concurrency = int(body.get("concurrency") or 1)
        otp_max_wait = int(body.get("otp_max_wait") or 180)
        otp_poll_interval = int(body.get("otp_poll_interval") or 3)
    except (TypeError, ValueError):
        raise BadRequest("数量、并发、取码超时必须是整数")
    if not 1 <= count <= 500:
        raise BadRequest("数量必须在 1..500 之间")
    if not 1 <= concurrency <= 32:
        raise BadRequest("并发必须在 1..32 之间")
    if not 10 <= otp_max_wait <= 1800:
        raise BadRequest("取码超时必须在 10..1800 秒之间")
    if not 1 <= otp_poll_interval <= 120:
        raise BadRequest("取码轮询间隔必须在 1..120 秒之间")
    if mode == "preflight":
        # preflight 只跑一次会话验证，数量和邮箱都不参与实际请求。
        count = 1
        concurrency = 1

    enable_2fa = body.get("enable_2fa", True)
    if isinstance(enable_2fa, str):
        enable_2fa = enable_2fa.lower() in ("1", "true", "yes", "on")
    else:
        enable_2fa = bool(enable_2fa)

    mail_lines = _split_lines(body.get("mails"))
    for i, line in enumerate(mail_lines, 1):
        if not _valid_mail_entry(line):
            raise BadRequest(f"第 {i} 条邮箱格式不对，必须是 email----code_url")
    # 同一邮箱只保留第一条，避免批量注册时互相覆盖。
    deduped_mail = []
    seen_emails: set[str] = set()
    for line in mail_lines:
        email = line.partition("----")[0].strip().lower()
        if email not in seen_emails:
            seen_emails.add(email)
            deduped_mail.append(line)
    mail_lines = deduped_mail

    proxy_count = _enabled_proxy_count()
    if mode != "dry-run" and proxy_count == 0:
        raise BadRequest("代理池为空：请先在代理池页面添加并启用代理")

    if mode == "live":
        if not body.get("confirm_live"):
            raise BadRequest("真实注册需要显式确认 confirm_live=true")
        if not mail_lines:
            raise BadRequest("真实注册至少需要一条 email----code_url")
        if count > len(mail_lines):
            raise BadRequest(f"数量 {count} 超过邮箱条目数 {len(mail_lines)}")

    log_level = str(body.get("log_level") or "info").strip().lower()
    if log_level not in ("trace", "debug", "info", "warn", "error", "off"):
        raise BadRequest("日志级别不合法")

    fp_country = str(body.get("fp_country") or "").strip().upper()
    if fp_country and not re.fullmatch(r"[A-Z]{2}", fp_country):
        raise BadRequest("指纹区域必须是两位国家代码，如 JP / US")
    fp_seed = str(body.get("fp_seed") or "").strip()
    if len(fp_seed) > 200 or "\n" in fp_seed or "\r" in fp_seed:
        raise BadRequest("指纹 seed 不合法")

    binary = _resolve_sentinel_bin()
    cmd = [binary, "register", "--db", os.path.abspath(DB_PATH)]
    if mode == "live":
        cmd.append("--live")
    elif mode == "preflight":
        cmd.append("--preflight")
    else:
        cmd.append("--dry-run")
    cmd += ["-n", str(count), "--concurrency", str(concurrency)]
    cmd.append("--2fa" if enable_2fa else "--no-2fa")

    env = os.environ.copy()
    for key in (
        "SENTINEL_PROXY", "SENTINEL_PROXY_POOL", "SENTINEL_PROXY_POOL_FILE",
        "REG_MAIL_ENTRY", "REG_MAIL_ENTRY_FILE", "REG_MAIL_API_BASE_URL",
        "REG_MAIL_API_TOKEN", "REG_MAIL_ALLOW_INSECURE",
        "SENTINEL_COUNT", "SENTINEL_ENABLE_2FA", "OTP_MAX_WAIT",
        "OTP_POLL_INTERVAL", "SENTINEL_LIVE_REGISTER", "SENTINEL_FP_COUNTRY",
        "SENTINEL_FP_SEED", "SENTINEL_LOG",
    ):
        env.pop(key, None)

    env["SENTINEL_DB_PATH"] = os.path.abspath(DB_PATH)
    env["SENTINEL_COUNT"] = str(count)
    env["SENTINEL_ENABLE_2FA"] = "1" if enable_2fa else "0"
    env["OTP_MAX_WAIT"] = str(otp_max_wait)
    env["OTP_POLL_INTERVAL"] = str(otp_poll_interval)
    env["SENTINEL_LOG"] = log_level
    if fp_country:
        env["SENTINEL_FP_COUNTRY"] = fp_country
    if fp_seed:
        env["SENTINEL_FP_SEED"] = fp_seed
    if mail_lines:
        env["REG_MAIL_ENTRY"] = "\n".join(mail_lines)
        if any(_is_loopback_http(line.partition("----")[2].strip()) for line in mail_lines):
            env["REG_MAIL_ALLOW_INSECURE"] = "1"
    elif mode == "preflight":
        # CLI 在进入 preflight 分支前也会检查邮箱配置；给一个不会被使用的占位，
        # 避免“只验证会话”被邮箱前置条件拦住。
        env["REG_MAIL_ENTRY"] = "preflight@example.invalid----https://example.invalid/preflight"

    summary = {
        "mode": mode,
        "count": count,
        "concurrency": concurrency,
        "mail_count": len(mail_lines),
        "proxy_count": proxy_count,
        "enable_2fa": enable_2fa,
    }
    return cmd, env, summary


def _safe_log_line(line: str) -> str:
    line = (line or "").replace("\x00", "").rstrip()
    line = re.sub(r"(?i)(api_key=)[^&\s]+", r"\1***", line)
    line = re.sub(r"(?i)(authorization:\s*bearer\s+)\S+", r"\1***", line)
    return line[:4000]


def _job_view(job: dict) -> dict:
    return {
        "id": job["id"],
        "status": job.get("status", "queued"),
        "mode": job.get("summary", {}).get("mode", ""),
        "count": job.get("summary", {}).get("count", 0),
        "concurrency": job.get("summary", {}).get("concurrency", 1),
        "mail_count": job.get("summary", {}).get("mail_count", 0),
        "proxy_count": job.get("summary", {}).get("proxy_count", 0),
        "enable_2fa": job.get("summary", {}).get("enable_2fa", True),
        "created_at": job.get("created_at", 0),
        "started_at": job.get("started_at", 0),
        "ended_at": job.get("ended_at", 0),
        "returncode": job.get("returncode"),
        "error": job.get("error", ""),
        "log": list(job.get("log", [])),
    }


def _kill_process_tree(proc: subprocess.Popen) -> None:
    """终止注册进程；Windows 下连同子进程一起结束，避免 stdout 管道不释放。"""
    if proc.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _run_registration(job_id: str, cmd: list[str], env: dict) -> None:
    global ACTIVE_JOB_ID
    proc = None
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=SENTINEL_WORKDIR,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            start_new_session=(os.name != "nt"),
        )
        with JOBS_LOCK:
            job = JOBS[job_id]
            job["proc"] = proc
            job["status"] = "running"
            job["started_at"] = time.time()
            stopping = bool(job.get("stopping"))
        if stopping:
            _kill_process_tree(proc)

        if proc.stdout is not None:
            for raw in iter(proc.stdout.readline, ""):
                line = _safe_log_line(raw)
                if not line:
                    continue
                with JOBS_LOCK:
                    job = JOBS.get(job_id)
                    if job is not None:
                        job["log"].append(line)

        rc = proc.wait()
        with JOBS_LOCK:
            job = JOBS.get(job_id)
            if job is not None:
                job["returncode"] = rc
                job["ended_at"] = time.time()
                if job.get("stopping"):
                    job["status"] = "cancelled"
                else:
                    job["status"] = "succeeded" if rc == 0 else "failed"
    except Exception as err:  # 文件不存在、权限、进程启动失败等
        with JOBS_LOCK:
            job = JOBS.get(job_id)
            if job is not None:
                job["status"] = "failed"
                job["error"] = f"{type(err).__name__}: {err}"
                job["log"].append(job["error"])
                job["ended_at"] = time.time()
    finally:
        if proc is not None:
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except Exception:
                pass
        with JOBS_LOCK:
            if ACTIVE_JOB_ID == job_id:
                ACTIVE_JOB_ID = None


def start_registration(body: dict) -> dict:
    global ACTIVE_JOB_ID
    cmd, env, summary = _build_registration(body)

    with JOBS_LOCK:
        if ACTIVE_JOB_ID:
            running = JOBS.get(ACTIVE_JOB_ID)
            if running and running.get("status") in ("queued", "running", "stopping"):
                raise Conflict(f"已有注册任务在运行：{ACTIVE_JOB_ID}")

        # 只保留最近 20 个任务，防止常驻进程无限增长。
        if len(JOBS) >= 20:
            finished = [
                jid for jid, job in JOBS.items()
                if job.get("status") in ("succeeded", "failed", "cancelled")
            ]
            for jid in finished[: max(0, len(JOBS) - 19)]:
                JOBS.pop(jid, None)

        job_id = uuid.uuid4().hex[:12]
        job = {
            "id": job_id,
            "status": "queued",
            "summary": summary,
            "created_at": time.time(),
            "started_at": 0,
            "ended_at": 0,
            "returncode": None,
            "error": "",
            "log": deque(maxlen=MAX_LOG_LINES),
            "proc": None,
            "stopping": False,
        }
        JOBS[job_id] = job
        ACTIVE_JOB_ID = job_id

    threading.Thread(
        target=_run_registration,
        args=(job_id, cmd, env),
        name=f"register-{job_id}",
        daemon=True,
    ).start()
    with JOBS_LOCK:
        return _job_view(JOBS[job_id])


def stop_registration(job_id: str) -> dict | None:
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if job is None:
            return None
        job["stopping"] = True
        if job.get("status") in ("queued", "running"):
            job["status"] = "stopping"
        proc = job.get("proc")
        view = _job_view(job)
    if proc is not None:
        _kill_process_tree(proc)
    return view


# ─────────────────────────── 套餐刷新任务 ───────────────────────────
#
# 一键刷新是几百个号的长活，必须后台跑、并发跑、每号单独提交：
# 同步串行跑会变成一个巨型写事务，事务期间整个库不可写（其它请求 15s 后
# 直接 500 database is locked），而且末尾才 commit，页面上什么进度都看不到。

REFRESH_JOBS: dict[str, dict] = {}
REFRESH_LOCK = threading.Lock()
ACTIVE_REFRESH_ID: str | None = None
REFRESH_MAX_JOBS = 5
REFRESH_CONCURRENCY = 8
PLAN_PROXY_ATTEMPTS = 2  # 批量刷新时一个号最多换几条代理（并发已经吸收掉死出口）
SINGLE_PROXY_ATTEMPTS = 5  # 单号刷新只有一次机会，多试几条


def _refresh_view(job: dict) -> dict:
    return {
        "id": job["id"],
        "status": job.get("status", "queued"),
        "total": job.get("total", 0),
        "done": job.get("done", 0),
        "ok": job.get("ok", 0),
        "failed": job.get("failed", 0),
        "offers": job.get("offers", 0),
        "renewed": job.get("renewed", 0),
        "skipped": job.get("skipped", 0),
        "bytes": job.get("bytes", 0),
        "concurrency": job.get("concurrency", REFRESH_CONCURRENCY),
        "created_at": job.get("created_at", 0),
        "started_at": job.get("started_at", 0),
        "ended_at": job.get("ended_at", 0),
        "error": job.get("error", ""),
        "log": list(job.get("log", [])),
    }


def _cookie_header(raw: str) -> str:
    """库里的 cookies 列 → 请求头（换行/分号两种写法都归一）。"""
    pairs = [
        p.strip()
        for p in (raw or "").replace("\n", "; ").split(";")
        if "=" in p
    ]
    return "; ".join(pairs)


def mint_access_token(
    cookies: str,
    proxies: list[str],
    start: int,
    attempts: int = COOKIE_RENEW_ATTEMPTS,
    deadline: float | None = None,
) -> tuple[str, str]:
    """用 session cookie 换一个新的 access_token：(新 at, 错误)。

    at 只有 10 天有效期，session cookie 有 3 个月，所以过期就靠这里续。
    `deadline`（monotonic）是调用方的总预算，续期不能把它吃穿。
    """
    header = _cookie_header(cookies)
    if not header:
        return "", "没有 cookies，无法续期"
    last_error = ""
    for offset in range(min(attempts, len(proxies))):
        timeout = PLAN_TIMEOUT
        if deadline is not None:
            left = deadline - time.monotonic()
            if left < 1:
                last_error = "续期超过时间预算"
                break
            timeout = min(timeout, left)
        candidate = proxies[(start + offset) % len(proxies)]
        proxy = proxy_url(candidate)
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy})
        )
        req = urllib.request.Request(
            SESSION_URL,
            headers={
                "accept": "application/json",
                "user-agent": UA,
                "referer": "https://chatgpt.com/",
                "cookie": header,
            },
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                body = json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as err:
            last_error = f"session HTTP {err.code}"
            continue
        except Exception as err:
            last_error = f"{type(err).__name__}: {err}"
            continue
        token = str(body.get("accessToken") or "").strip() if isinstance(body, dict) else ""
        if token:
            return token, ""
        last_error = "session 响应里没有 accessToken"
    return "", last_error or "代理池为空"


def token_expired(token: str, skew: int = 0) -> bool:
    """JWT 的 `exp` 是否已过（不验签，只读声明）。

    at 只有 10 天有效期，库里存的很可能早就过期；先本地判掉能省一次 401 往返。
    """
    parts = (token or "").split(".")
    if len(parts) < 2:
        return False  # 不是 JWT，交给 401 分支处理
    seg = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(seg))
    except Exception:
        return False
    exp = payload.get("exp")
    return isinstance(exp, (int, float)) and exp <= time.time() + skew


def _fetch_one(
    token: str,
    proxies: list[str],
    start: int,
    attempts: int = PLAN_PROXY_ATTEMPTS,
    cookies: str = "",
    budget: float | None = None,
) -> tuple[dict | None, str, RefreshError | None, str]:
    """取一个号的套餐：(plan, 命中代理, 失败原因, 续期得到的新 at)。

    从 `start` 开始顺延取代理；死代理继续换下一条。`budget` 是这次调用的总预算
    （秒）：每跳的超时取 min(PLAN_TIMEOUT, 剩余预算)，预算用完立刻收口，同步接口
    不会拖过前端等待上限。
    at 过期就先用 cookie 换新的（本地能看出过期时直接换，省一次 401）；
    401/403/404 说明 at 过期或被吊销：有 cookie 再换一次，换完还被拒就是真 revoked
    （要密码 + TOTP 重新登录）。
    """
    deadline = None if budget is None else time.monotonic() + budget
    renewed = ""
    last_error: RefreshError | None = None
    last_label = ""
    tried = 0

    def remaining() -> float | None:
        return None if deadline is None else deadline - time.monotonic()

    # 本地就能判断过期：直接换，别浪费一次代理往返
    if cookies and token_expired(token):
        new_token, why = mint_access_token(cookies, proxies, start, deadline=deadline)
        if new_token:
            renewed = new_token
            token = new_token
        else:
            last_error = RefreshError(
                "token_renew_failed", f"at 已过期且续期失败：{why}", status=409,
            )

    for offset in range(min(attempts, len(proxies))):
        left = remaining()
        if left is not None and left < 1:
            last_error = RefreshError(
                "refresh_timeout",
                f"单号刷新超过 {budget:g}s 预算仍未成功（已试 {tried} 条代理）",
                status=504,
                detail=last_error.message if last_error else "",
            )
            break
        candidate = proxies[(start + offset) % len(proxies)]
        label = proxy_label(candidate)
        last_label = label
        proxy = proxy_url(candidate)
        timeout = PLAN_TIMEOUT if left is None else min(PLAN_TIMEOUT, left)
        tried += 1
        try:
            return (
                fetch_plan(token, proxy, timeout),
                label + ("（at 已续期）" if renewed else ""),
                None,
                renewed,
            )
        except RefreshError as err:
            if err.http_status in (401, 403, 404):
                if not cookies:
                    return None, label, err, renewed
                if renewed:
                    return None, label, RefreshError(
                        "token_revoked",
                        f"{err.message}；at 已续期仍被拒（token revoked，要密码 + TOTP 重新登录）",
                        status=409,
                        detail=err.detail,
                        http_status=err.http_status,
                        retryable=False,
                    ), renewed
                new_token, why = mint_access_token(cookies, proxies, start, deadline=deadline)
                if not new_token:
                    return None, label, RefreshError(
                        "token_renew_failed",
                        f"{err.message}；用 cookie 续期失败：{why}",
                        status=409,
                        detail=err.detail,
                    ), renewed
                renewed = new_token
                token = new_token
                fresh_left = remaining()
                if fresh_left is not None and fresh_left < 1:
                    return None, label, RefreshError(
                        "refresh_timeout",
                        f"单号刷新超过 {budget:g}s 预算（续期用完了）",
                        status=504,
                    ), renewed
                fresh_timeout = PLAN_TIMEOUT if fresh_left is None else min(PLAN_TIMEOUT, fresh_left)
                try:
                    return (
                        fetch_plan(token, proxy, fresh_timeout),
                        label + "（at 已续期）",
                        None,
                        renewed,
                    )
                except RefreshError as err2:
                    if err2.http_status in (401, 403, 404):
                        return None, label, RefreshError(
                            "token_revoked",
                            f"{err2.message}；续期后仍被拒（token 已 revoked，要密码 + TOTP 重新登录）",
                            status=409,
                            detail=err2.detail,
                            http_status=err2.http_status,
                            retryable=False,
                        ), renewed
                    last_error = err2
                continue
            last_error = err
            if not err.retryable:
                break
    if last_error is None:
        last_error = RefreshError("proxy_pool_empty", "代理池为空", status=400, retryable=False)
    return None, last_label, last_error, renewed


def _group_items(items: list[dict], limit: int = 6) -> str:
    return " ".join(str(i["label"]) for i in items[:limit])


def _run_refresh(job_id: str, ids: list[int]) -> None:
    global ACTIVE_REFRESH_ID
    conn = None
    try:
        conn = db()
        sql = "select id,email,access_token,cookies,disabled from accounts"
        params: tuple = ()
        if ids:
            sql += " where id in (%s)" % ",".join("?" * len(ids))
            params = tuple(ids)
        rows = conn.execute(sql + " order by id", params).fetchall()
        proxies = [
            r["line"]
            for r in conn.execute("select line from proxy_pool where enabled = 1 order by id").fetchall()
        ]
        if not proxies:
            raise RuntimeError("代理池为空：请先在代理池添加并启用代理（本功能不走直连）")

        targets, skipped = [], 0
        for r in rows:
            token = (r["access_token"] or "").strip()
            if r["disabled"] or not token:
                skipped += 1
                continue
            targets.append((r["id"], r["email"], token, r["cookies"] or ""))

        with REFRESH_LOCK:
            job = REFRESH_JOBS[job_id]
            job["status"] = "running"
            job["started_at"] = time.time()
            job["total"] = len(targets)
            job["skipped"] = skipped
            concurrency = int(job.get("concurrency") or REFRESH_CONCURRENCY)
            if skipped:
                job["log"].append(f"跳过 {skipped} 个号（已标记失效或没有 access_token）")

        stopping = False
        with ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix=f"refresh-{job_id}") as pool:
            futures = {
                pool.submit(_fetch_one, token, proxies, index, PLAN_PROXY_ATTEMPTS, cookies): (aid, email)
                for index, (aid, email, token, cookies) in enumerate(targets)
            }
            for future in as_completed(futures):
                with REFRESH_LOCK:
                    job = REFRESH_JOBS.get(job_id)
                    if job is None or job.get("stopping"):
                        stopping = True
                        for pending in futures:
                            pending.cancel()
                        break

                account_id, email = futures[future]
                try:
                    plan, used_proxy, error, renewed = future.result()
                except Exception as err:  # 线程里漏出来的异常
                    plan, used_proxy, error, renewed = None, "", f"{type(err).__name__}: {err}", ""

                # 续期拿到的新 at 立刻写回库：下次不用再换，别的功能也能直接用
                if renewed:
                    conn.execute(
                        "update accounts set access_token=?, updated_at=strftime('%s','now')"
                        " where id=?",
                        (renewed, account_id),
                    )
                    conn.commit()
                    with REFRESH_LOCK:
                        job = REFRESH_JOBS.get(job_id)
                        if job is not None:
                            job["renewed"] = job.get("renewed", 0) + 1

                if plan is None:
                    with REFRESH_LOCK:
                        job = REFRESH_JOBS.get(job_id)
                        if job is not None:
                            job["done"] += 1
                            job["failed"] += 1
                            job["log"].append(f"#{account_id} {email} 失败：{error.code} {error.message}")
                    continue

                # 每号单独提交：刷新一个就能看到一个，中途停/崩都不丢，也不长时间占写锁
                conn.execute(
                    "update accounts set plan_type=?, plan_display=?, is_trial=?, "
                    "trial_state=?, eligible_new_user=?, has_discount=?, discount_summary=?, "
                    "discounts_json=?, plan_updated_at=strftime('%s','now') where id=?",
                    (
                        plan["plan_type"],
                        plan["plan_display"],
                        1 if plan["is_trial"] else 0,
                        plan["trial_state"],
                        1 if plan["eligible_new_user"] else 0,
                        1 if plan["has_discount"] else 0,
                        plan["discount_summary"],
                        json.dumps(plan["discounts"], ensure_ascii=False),
                        account_id,
                    ),
                )
                conn.commit()

                has_offer = any(d.get("kind") != "trial" for d in plan["discounts"])
                with REFRESH_LOCK:
                    job = REFRESH_JOBS.get(job_id)
                    if job is not None:
                        job["done"] += 1
                        job["ok"] += 1
                        job["bytes"] += int(plan.get("cost_bytes") or 0)
                        if has_offer:
                            job["offers"] += 1
                        offers = _group_items(plan["discounts"])
                        job["log"].append(
                            f"#{account_id} {email} {plan['plan_display'] or '-'}"
                            f"{' · ' + offers if offers else ''} (via {used_proxy})"
                        )

        with REFRESH_LOCK:
            job = REFRESH_JOBS.get(job_id)
            if job is not None:
                job["status"] = "cancelled" if stopping else "succeeded"
                job["ended_at"] = time.time()
    except Exception as err:
        with REFRESH_LOCK:
            job = REFRESH_JOBS.get(job_id)
            if job is not None:
                job["status"] = "failed"
                job["error"] = f"{type(err).__name__}: {err}"
                job["log"].append(job["error"])
                job["ended_at"] = time.time()
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        with REFRESH_LOCK:
            if ACTIVE_REFRESH_ID == job_id:
                ACTIVE_REFRESH_ID = None


def start_refresh(ids: list[int] | None, concurrency: int) -> dict:
    global ACTIVE_REFRESH_ID
    concurrency = max(1, min(32, int(concurrency or REFRESH_CONCURRENCY)))
    with REFRESH_LOCK:
        if ACTIVE_REFRESH_ID:
            running = REFRESH_JOBS.get(ACTIVE_REFRESH_ID)
            if running and running.get("status") in ("queued", "running", "stopping"):
                raise Conflict(f"已有套餐刷新任务在跑（{ACTIVE_REFRESH_ID}），等它结束或先停止")
        if len(REFRESH_JOBS) >= REFRESH_MAX_JOBS:
            for jid in [
                j for j, job in REFRESH_JOBS.items()
                if job.get("status") in ("succeeded", "failed", "cancelled")
            ]:
                REFRESH_JOBS.pop(jid, None)
                if len(REFRESH_JOBS) < REFRESH_MAX_JOBS:
                    break
        job_id = uuid.uuid4().hex[:12]
        REFRESH_JOBS[job_id] = {
            "id": job_id,
            "status": "queued",
            "total": 0,
            "done": 0,
            "ok": 0,
            "failed": 0,
            "offers": 0,
            "renewed": 0,
            "skipped": 0,
            "bytes": 0,
            "concurrency": concurrency,
            "created_at": time.time(),
            "started_at": 0,
            "ended_at": 0,
            "error": "",
            "log": deque(maxlen=MAX_LOG_LINES),
            "stopping": False,
        }
        ACTIVE_REFRESH_ID = job_id

    threading.Thread(
        target=_run_refresh,
        args=(job_id, list(ids or [])),
        name=f"refresh-{job_id}",
        daemon=True,
    ).start()
    with REFRESH_LOCK:
        return _refresh_view(REFRESH_JOBS[job_id])


def stop_refresh(job_id: str) -> dict | None:
    with REFRESH_LOCK:
        job = REFRESH_JOBS.get(job_id)
        if job is None:
            return None
        job["stopping"] = True
        if job.get("status") in ("queued", "running"):
            job["status"] = "stopping"
        return _refresh_view(job)


# ─────────────────────────── HTTP ───────────────────────────

class Handler(BaseHTTPRequestHandler):
    server_version = "sentinel-console/1.2"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status: int, body: bytes, ctype: str) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            # 浏览器先走了（关页面 / 单号刷新等到超时）：结果没人收。这里吞掉是为了
            # 不再往半死的连接上写第二次，也不把一次正常收尾刷成 traceback。
            self.close_connection = True

    def _json(self, payload: dict, status: int = 200) -> None:
        self._send(
            status,
            json.dumps(payload, ensure_ascii=False).encode(),
            "application/json; charset=utf-8",
        )

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode())
        except Exception:
            return {}

    # ---------- GET ----------
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        if path in ("/", "/index.html"):
            index = os.path.join(ROOT, "index.html")
            if not os.path.exists(index):
                return self._json({"error": "index.html 不存在"}, 500)
            with open(index, "rb") as fh:
                return self._send(200, fh.read(), "text/html; charset=utf-8")
        if path == "/api/accounts/refresh/status":
            qs = parse_qs(parsed.query)
            jid = (qs.get("id") or [""])[0].strip()
            with REFRESH_LOCK:
                # 不带 id：优先当前在跑的任务，否则给最近一个（页面刷新后还能接着看进度）
                if not jid:
                    jid = ACTIVE_REFRESH_ID or (next(reversed(REFRESH_JOBS)) if REFRESH_JOBS else "")
                job = REFRESH_JOBS.get(jid)
                view = _refresh_view(job) if job is not None else None
            if view is None:
                return self._json({"error": "没有找到刷新任务", "job": None}, 404)
            return self._json({"ok": True, "job": view})
        if path == "/api/summary":
            try:
                conn = db()
                seed_proxies_from_file(conn)
                accounts = read_accounts(conn)
                mail = read_mail()
                proxies = read_proxies(conn)
                conn.close()
                by_email = {a["email"].lower(): a for a in accounts}
                for entry in mail:
                    acc = by_email.get(entry["email"].lower())
                    entry["registered"] = bool(acc)
                    entry["account_id"] = acc["id"] if acc else None
                    entry["has_totp"] = bool(acc and acc["has_totp"])
                return self._json(
                    {
                        "accounts": accounts,
                        "mail": mail,
                        "proxies": proxies,
                        "stats": {
                            "accounts": len(accounts),
                            "trial": sum(1 for a in accounts if a["is_trial"] or a["trial_state"]),
                            "disabled": sum(1 for a in accounts if a["disabled"]),
                            "registered": sum(1 for a in accounts if a["status"] == "registered"),
                            "with_totp": sum(1 for a in accounts if a["has_totp"]),
                            "with_plan": sum(1 for a in accounts if a["plan_display"]),
                            "with_discount": sum(1 for a in accounts if a["has_discount"]),
                            # 不含免费试用：真金白银的折扣（半价 / 已应用 / 促销）
                            "with_offer": sum(
                                1 for a in accounts
                                if any(d.get("kind") != "trial" for d in a["discounts"])
                            ),
                            "mail_total": len(mail),
                            "mail_used": sum(1 for m in mail if m["registered"]),
                            "proxy_total": len(proxies),
                            "proxy_enabled": sum(1 for p in proxies if p["enabled"]),
                        },
                        "paths": {
                            "db": os.path.abspath(DB_PATH),
                            "mail": os.path.abspath(MAIL_FILE),
                            "proxy_file": os.path.abspath(PROXY_FILE),
                        },
                    }
                )
            except Exception as err:
                return self._json({"error": f"{type(err).__name__}: {err}"}, 500)
        if path == "/api/register/status":
            qs = parse_qs(parsed.query)
            job_id = (qs.get("id") or [""])[0].strip()
            with JOBS_LOCK:
                if not job_id:
                    job_id = ACTIVE_JOB_ID or (next(reversed(JOBS)) if JOBS else "")
                job = JOBS.get(job_id)
                if job is None:
                    return self._json({"error": "任务不存在"}, 404)
                return self._json(_job_view(job))
        if path == "/api/health":
            return self._json({"ok": True})
        self._json({"error": "not found"}, 404)

    # ---------- POST ----------
    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        body = self._body()
        if path == "/api/register":
            try:
                job = start_registration(body)
                return self._json({"ok": True, **job}, 202)
            except Conflict as err:
                return self._json({"error": str(err)}, 409)
            except BadRequest as err:
                return self._json({"error": str(err)}, 400)
            except Exception as err:
                return self._json({"error": f"{type(err).__name__}: {err}"}, 500)

        if path == "/api/register/stop":
            job_id = str(body.get("id") or "").strip()
            if not job_id:
                return self._json({"error": "缺少任务 id"}, 400)
            job = stop_registration(job_id)
            if job is None:
                return self._json({"error": "任务不存在"}, 404)
            return self._json({"ok": True, **job})

        try:
            conn = db()
            if path == "/api/proxies":
                raw = body.get("lines") or body.get("line") or ""
                replace = bool(body.get("replace"))
                lines = []
                for line in raw.replace(";", "\n").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#") or not parse_proxy_line(line)["valid"]:
                        continue
                    if line not in lines:
                        lines.append(line)
                if replace and not lines:
                    conn.close()
                    return self._json({"error": "没有有效代理，代理池未修改"}, 400)
                deleted = 0
                if replace:
                    deleted = conn.execute("DELETE FROM proxy_pool").rowcount
                    conn.execute("DELETE FROM sqlite_sequence WHERE name='proxy_pool'")
                added = 0
                for line in lines:
                    cur = conn.execute(
                        "INSERT INTO proxy_pool (line, enabled, note, created_at)"
                        " VALUES (?, 1, ?, strftime('%s','now')) ON CONFLICT(line) DO NOTHING",
                        (line, body.get("note") or ""),
                    )
                    added += cur.rowcount
                conn.commit()
                conn.close()
                return self._json({"ok": True, "added": added, "deleted": deleted, "replaced": replace})

            if path == "/api/proxies/import":
                if not os.path.exists(PROXY_FILE):
                    conn.close()
                    return self._json({"error": f"代理文件不存在：{PROXY_FILE}"}, 400)
                lines = []
                with open(PROXY_FILE, "r", encoding="utf-8-sig", errors="replace") as fh:
                    for raw in fh:
                        line = raw.strip()
                        if not line or line.startswith("#") or not parse_proxy_line(line)["valid"]:
                            continue
                        if line not in lines:
                            lines.append(line)
                if not lines:
                    conn.close()
                    return self._json(
                        {"error": "proxy.txt 里没有有效代理，代理池未修改；请检查文件内容或改用文本框覆盖"},
                        400,
                    )
                deleted = conn.execute("DELETE FROM proxy_pool").rowcount
                conn.execute("DELETE FROM sqlite_sequence WHERE name='proxy_pool'")
                added = 0
                for line in lines:
                    conn.execute(
                        "INSERT INTO proxy_pool (line, enabled, created_at)"
                        " VALUES (?, 1, strftime('%s','now'))",
                        (line,),
                    )
                    added += 1
                conn.commit()
                conn.close()
                return self._json({"ok": True, "added": added, "deleted": deleted, "replaced": True})

            if path == "/api/proxies/toggle":
                pid = int(body.get("id") or 0)
                enabled = 1 if body.get("enabled") else 0
                cur = conn.execute("UPDATE proxy_pool SET enabled = ? WHERE id = ?", (enabled, pid))
                conn.commit()
                conn.close()
                return self._json({"ok": bool(cur.rowcount)})

            if path == "/api/proxies/delete":
                pid = int(body.get("id") or 0)
                cur = conn.execute("DELETE FROM proxy_pool WHERE id = ?", (pid,))
                conn.commit()
                conn.close()
                return self._json({"ok": bool(cur.rowcount)})

            if path == "/api/accounts/disabled":
                aid = int(body.get("id") or 0)
                disabled = 1 if body.get("disabled") else 0
                cur = conn.execute(
                    "UPDATE accounts SET disabled = ?, updated_at = strftime('%s','now') WHERE id = ?",
                    (disabled, aid),
                )
                conn.commit()
                conn.close()
                return self._json({"ok": bool(cur.rowcount), "disabled": bool(disabled)})

            if path == "/api/accounts/refresh":
                target = body.get("id")
                # 不带 id = 全量刷新：几百个号，必须后台跑，立刻返回任务
                if target is None or str(target).strip() == "":
                    ids = [
                        int(x) for x in (body.get("ids") or [])
                        if str(x).strip().isdigit()
                    ]
                    proxies = [
                        row["line"]
                        for row in conn.execute(
                            "select line from proxy_pool where enabled = 1 order by id"
                        ).fetchall()
                    ]
                    if not proxies:
                        conn.close()
                        return self._json(
                            {
                                "error": "代理池为空：请先在代理池添加并启用代理（本功能不走直连）",
                                "code": "proxy_pool_empty",
                            },
                            400,
                        )
                    # 任务一旦返回 202 就只能靠轮询看结果；一个都刷不了的请求要当场拒掉，
                    # 别让前端等一个 0 目标的「任务」。
                    if ids:
                        marks = ",".join("?" * len(ids))
                        eligible = conn.execute(
                            "select count(*) from accounts where id in (%s)"
                            " and disabled = 0 and trim(access_token) <> ''" % marks,
                            tuple(ids),
                        ).fetchone()[0]
                    else:
                        eligible = conn.execute(
                            "select count(*) from accounts"
                            " where disabled = 0 and trim(access_token) <> ''"
                        ).fetchone()[0]
                    try:
                        concurrency = int(body.get("concurrency") or REFRESH_CONCURRENCY)
                    except (TypeError, ValueError):
                        conn.close()
                        return self._json(
                            {"error": "concurrency 必须是整数", "code": "bad_request"}, 400
                        )
                    conn.close()
                    if not eligible:
                        return self._json(
                            {
                                "error": "没有可刷新的账号（id 不存在、已停用或没有 access_token）",
                                "code": "no_target",
                            },
                            400,
                        )
                    try:
                        job = start_refresh(ids or None, concurrency)
                    except Conflict as err:
                        return self._json({"error": str(err), "code": "refresh_busy"}, 409)
                    return self._json({"ok": True, "job": job}, 202)

                try:
                    account_id = int(str(target).strip())
                except (TypeError, ValueError):
                    conn.close()
                    return self._json(
                        {"error": f"账号 id={target!r} 不是整数", "code": "bad_request"}, 400
                    )

                row = conn.execute(
                    "select id,email,access_token,cookies,disabled from accounts where id = ?",
                    (account_id,),
                ).fetchone()
                if row is None:
                    conn.close()
                    return self._json(
                        {"error": f"账号 id={account_id} 不存在", "code": "account_not_found"}, 404
                    )
                if row["disabled"]:
                    conn.close()
                    return self._json(
                        {
                            "error": f"账号 #{account_id} 已标记失效，先恢复再刷新",
                            "code": "account_disabled",
                        },
                        409,
                    )
                token = (row["access_token"] or "").strip()
                if not token:
                    conn.close()
                    return self._json(
                        {
                            "error": f"账号 #{account_id} 没有 access_token：先导入 token 或用 2fa 重新登录",
                            "code": "account_no_token",
                        },
                        409,
                    )
                proxies = [
                    p["line"]
                    for p in conn.execute(
                        "select line from proxy_pool where enabled = 1 order by id"
                    ).fetchall()
                ]
                if not proxies:
                    conn.close()
                    return self._json(
                        {
                            "error": "代理池为空：请先在代理池添加并启用代理（本功能不走直连）",
                            "code": "proxy_pool_empty",
                        },
                        400,
                    )

                # 从代理池随机一条起步（单号刷新只有这一次机会，死出口要多试几条）；
                # at 过期就用 cookie 续一次，绝不回落到直连。总预算掐在 40s，
                # 保证一定早于前端的 60s 放弃。
                plan, used_proxy, error, renewed = _fetch_one(
                    token,
                    proxies,
                    random.randrange(len(proxies)),
                    SINGLE_PROXY_ATTEMPTS,
                    row["cookies"] or "",
                    budget=SINGLE_REFRESH_BUDGET,
                )
                if renewed:
                    conn.execute(
                        "update accounts set access_token=?, updated_at=strftime('%s','now')"
                        " where id=?",
                        (renewed, account_id),
                    )
                    conn.commit()
                if plan is None:
                    conn.close()
                    if error is None:
                        raise RuntimeError("_fetch_one 没返回计划也没返回错误（内部状态不一致）")
                    return self._json(
                        {
                            "error": error.message,
                            "code": error.code,
                            "detail": error.detail,
                            "proxy": used_proxy,
                            "renewed": bool(renewed),
                        },
                        error.status,
                    )

                plan["proxy"] = used_proxy
                conn.execute(
                    "update accounts set plan_type=?, plan_display=?, is_trial=?, "
                    "trial_state=?, eligible_new_user=?, has_discount=?, discount_summary=?, "
                    "discounts_json=?, plan_updated_at=strftime('%s','now') where id=?",
                    (
                        plan["plan_type"],
                        plan["plan_display"],
                        1 if plan["is_trial"] else 0,
                        plan["trial_state"],
                        1 if plan["eligible_new_user"] else 0,
                        1 if plan["has_discount"] else 0,
                        plan["discount_summary"],
                        json.dumps(plan["discounts"], ensure_ascii=False),
                        account_id,
                    ),
                )
                conn.commit()
                conn.close()
                return self._json(
                    {
                        "ok": True,
                        "results": [
                            {
                                "id": account_id,
                                "email": row["email"],
                                "ok": True,
                                "plan": plan,
                                "renewed": bool(renewed),
                            }
                        ],
                        "bytes": int(plan.get("cost_bytes") or plan.get("body_bytes") or 0),
                    }
                )

            if path == "/api/accounts/refresh/stop":
                conn.close()
                jid = str(body.get("id") or "").strip()
                with REFRESH_LOCK:
                    if not jid:
                        jid = ACTIVE_REFRESH_ID or ""
                view = stop_refresh(jid) if jid else None
                if view is None:
                    return self._json({"error": "没有找到刷新任务"}, 404)
                # stop 只置标志，工作线程处理完手上的号自己收尾
                return self._json({"ok": True, "job": view})

            conn.close()
            self._json({"error": "not found"}, 404)
        except Exception as err:
            self._json({"error": f"{type(err).__name__}: {err}"}, 500)


def main() -> int:
    parser = argparse.ArgumentParser(description="sentinel-rs 控制台")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8790)
    args = parser.parse_args()

    conn = db()
    seed_proxies_from_file(conn)
    conn.close()

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"[console] http://{args.host}:{args.port}", flush=True)
    print(f"[console] db={os.path.abspath(DB_PATH)}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
