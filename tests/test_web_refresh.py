"""刷新套餐接口的失败语义回归（stdlib unittest，不碰真实账号/代理/上游）。

跑法：python -m unittest discover -s tests -p "test_web_refresh.py" -v
"""
from __future__ import annotations

import importlib.util
import json
import os
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

APP_PATH = Path(__file__).resolve().parent.parent / "web" / "app.py"

spec = importlib.util.spec_from_file_location("console_app", APP_PATH)
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


def make_db(path: str) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL DEFAULT '',
            access_token TEXT NOT NULL DEFAULT '',
            totp_secret TEXT NOT NULL DEFAULT '',
            cookies TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'pending',
            created_at INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL DEFAULT 0,
            plan_type TEXT NOT NULL DEFAULT '',
            plan_display TEXT NOT NULL DEFAULT '',
            is_trial INTEGER NOT NULL DEFAULT 0,
            trial_state TEXT NOT NULL DEFAULT '',
            eligible_new_user INTEGER NOT NULL DEFAULT 0,
            has_discount INTEGER NOT NULL DEFAULT 0,
            discount_summary TEXT NOT NULL DEFAULT '',
            discounts_json TEXT NOT NULL DEFAULT '',
            plan_updated_at INTEGER NOT NULL DEFAULT 0,
            disabled INTEGER NOT NULL DEFAULT 0
        );
        """
    )
    conn.commit()
    conn.close()
    app.DB_PATH = path  # db() 在调用时读这个全局，先指过去再建 proxy_pool
    conn = app.db()  # 建 proxy_pool、补齐列；与真实启动路径一致
    conn.close()


class ConsoleCase(unittest.TestCase):
    """每个用例一份临时库 + 一个本地控制台实例。"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="refresh-test-")
        self.db_path = os.path.join(self.tmp.name, "sentinel-rs.db")
        make_db(self.db_path)
        app.DB_PATH = self.db_path
        app.REFRESH_JOBS.clear()
        app.ACTIVE_REFRESH_ID = None
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def sql(self, statement: str, params: tuple = ()) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.execute(statement, params)
        conn.commit()
        conn.close()

    def post(self, path: str, payload: dict) -> tuple[int, dict]:
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(payload).encode(),
            headers={"content-type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return resp.status, json.loads(resp.read().decode())
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode())


class TestSingleRefreshFailure(ConsoleCase):
    def test_missing_token_is_409_with_code(self):
        self.sql("INSERT INTO accounts (id,email,access_token) VALUES (1,'a@example.invalid','')")
        status, body = self.post("/api/accounts/refresh", {"id": 1})
        self.assertEqual(status, 409)
        self.assertEqual(body["code"], "account_no_token")

    def test_unknown_account_is_404(self):
        status, body = self.post("/api/accounts/refresh", {"id": 999})
        self.assertEqual(status, 404)
        self.assertEqual(body["code"], "account_not_found")

    def test_non_numeric_id_is_400_not_batch(self):
        status, body = self.post("/api/accounts/refresh", {"id": "abc"})
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "bad_request")

    def test_disabled_account_is_409(self):
        self.sql(
            "INSERT INTO accounts (id,email,access_token,disabled) VALUES (1,'a@example.invalid','t',1)"
        )
        status, body = self.post("/api/accounts/refresh", {"id": 1})
        self.assertEqual(status, 409)
        self.assertEqual(body["code"], "account_disabled")

    def test_empty_proxy_pool_is_400(self):
        self.sql("INSERT INTO accounts (id,email,access_token) VALUES (1,'a@example.invalid','t')")
        status, body = self.post("/api/accounts/refresh", {"id": 1})
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "proxy_pool_empty")

    def test_dead_proxy_is_502_not_200(self):
        self.sql("INSERT INTO accounts (id,email,access_token) VALUES (1,'a@example.invalid','t')")
        self.sql("INSERT INTO proxy_pool (line,enabled) VALUES ('127.0.0.1:9',1)")
        status, body = self.post("/api/accounts/refresh", {"id": 1})
        self.assertEqual(status, 502)
        self.assertEqual(body["code"], "proxy_unreachable")
        self.assertIn("error", body)
        self.assertNotIn("ok", body)

    def test_hanging_proxy_returns_504_within_budget(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        held = []

        def accept():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                held.append(conn)

        threading.Thread(target=accept, daemon=True).start()
        port = srv.getsockname()[1]
        self.sql("INSERT INTO accounts (id,email,access_token) VALUES (1,'a@example.invalid','t')")
        self.sql("INSERT INTO proxy_pool (line,enabled) VALUES (?,1)", (f"127.0.0.1:{port}",))
        old_budget, old_timeout = app.SINGLE_REFRESH_BUDGET, app.PLAN_TIMEOUT
        app.SINGLE_REFRESH_BUDGET, app.PLAN_TIMEOUT = 1.0, 10
        try:
            started = time.monotonic()
            status, body = self.post("/api/accounts/refresh", {"id": 1})
            elapsed = time.monotonic() - started
        finally:
            app.SINGLE_REFRESH_BUDGET, app.PLAN_TIMEOUT = old_budget, old_timeout
            srv.close()
        self.assertEqual(status, 504)
        self.assertEqual(body["code"], "refresh_timeout")
        self.assertLess(elapsed, 5, "服务端必须在预算附近收口，不能拖到前端超时")


    def test_token_revoked_maps_to_409_with_detail(self):
        self.sql("INSERT INTO accounts (id,email,access_token) VALUES (1,'a@example.invalid','t')")
        self.sql("INSERT INTO proxy_pool (line,enabled) VALUES ('127.0.0.1:9',1)")
        original = app.fetch_plan

        def revoked(token, proxy, timeout):
            raise app.RefreshError(
                "token_revoked", "token 已 revoked", status=409, detail="token_revoked"
            )

        app.fetch_plan = revoked
        try:
            status, body = self.post("/api/accounts/refresh", {"id": 1})
        finally:
            app.fetch_plan = original
        self.assertEqual(status, 409)
        self.assertEqual(body["code"], "token_revoked")
        self.assertEqual(body["detail"], "token_revoked")


class TestBatchRefreshFailure(ConsoleCase):
    def test_no_eligible_account_is_400_not_empty_job(self):
        self.sql("INSERT INTO accounts (id,email,access_token) VALUES (1,'a@example.invalid','')")
        self.sql("INSERT INTO proxy_pool (line,enabled) VALUES ('127.0.0.1:9',1)")
        status, body = self.post("/api/accounts/refresh", {})
        self.assertEqual(status, 400)
        self.assertEqual(body["code"], "no_target")

    def test_eligible_batch_returns_job(self):
        self.sql("INSERT INTO accounts (id,email,access_token) VALUES (1,'a@example.invalid','t')")
        self.sql("INSERT INTO proxy_pool (line,enabled) VALUES ('127.0.0.1:9',1)")
        status, body = self.post("/api/accounts/refresh", {})
        self.assertEqual(status, 202)
        job_id = body["job"]["id"]
        self.assertTrue(job_id)
        # 等后台线程收尾并关掉自己的 DB 连接，否则 Windows 上临时库删不掉
        deadline = time.time() + 30
        while time.time() < deadline:
            with app.REFRESH_LOCK:
                job = app.REFRESH_JOBS.get(job_id) or {}
                state = job.get("status")
            if state not in ("queued", "running", "stopping"):
                break
            time.sleep(0.1)
        self.assertIn(state, ("succeeded", "failed", "cancelled"))


class TestFetchOneBudget(unittest.TestCase):
    def test_budget_is_enforced_and_reported_as_504(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        port = srv.getsockname()[1]
        held = []

        def accept():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                held.append(conn)  # 收下不回包，模拟卡死的代理

        threading.Thread(target=accept, daemon=True).start()
        old_timeout = app.PLAN_TIMEOUT
        app.PLAN_TIMEOUT = 10
        try:
            started = time.monotonic()
            plan, proxied, error, renewed = app._fetch_one(
                "not-a-jwt", [f"127.0.0.1:{port}"], 0, attempts=5, budget=0.6
            )
            elapsed = time.monotonic() - started
        finally:
            app.PLAN_TIMEOUT = old_timeout
            srv.close()
        self.assertIsNone(plan)
        self.assertEqual(error.code, "refresh_timeout")
        self.assertEqual(error.status, 504)
        self.assertLess(elapsed, 3, "预算必须掐死整次调用，不能 5 条代理各等满超时")


class TestUpstreamErrorDetail(unittest.TestCase):
    def test_http_error_body_is_kept(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                body = b'{"detail":"token_revoked"}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        old_url = app.PLAN_URL
        app.PLAN_URL = f"http://127.0.0.1:{srv.server_address[1]}/backend-api/accounts/check"
        try:
            with self.assertRaises(app.RefreshError) as ctx:
                app.fetch_plan("tok", f"http://127.0.0.1:{srv.server_address[1]}")
        finally:
            app.PLAN_URL = old_url
            srv.shutdown()
            srv.server_close()
        self.assertEqual(ctx.exception.code, "token_rejected")
        self.assertEqual(ctx.exception.status, 409)
        self.assertIn("token_revoked", ctx.exception.detail)


if __name__ == "__main__":
    unittest.main()
