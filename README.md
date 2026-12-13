# sentinel-rs（开源版）

OpenAI 注册链路中 **Sentinel token** 的 Rust 重实现，加上一套可用 `--live` 跑通的注册流程。

- **Sentinel VM**：不依赖 Node、不加载 `sdk.js`，直接解释服务端下发的 `dx` / `collector_dx` /
  `snapshot_dx` 指令程序，产出的 `t` / `so` 与真实 `sdk.js` **逐字节一致**。
- **传输层**：`wreq`（BoringSSL），模拟真实 Chrome 的 TLS(JA3/JA4) + HTTP/2 指纹。
- **注册流程**：warmup → signin → authorize → 设密码 → 邮箱取码 → OTP 校验 → 建号 →
  workspace/callback → session →（可选）TOTP 2FA → SQLite 落库。
- **邮箱层**：只依赖一个通用 HTTP 取码契约（见下文），**不绑定任何私有邮箱服务**；
  仓库自带 `tools/mock_mail.py` 作为自建服务的参考实现。

## 目录

| 路径 | 职责 |
| --- | --- |
| `src/value.rs` | JS 值模型：数字转字符串、严格相等、JSON 序列化、对象/数组 |
| `src/vm.rs` | 寄存器表 + 36 个 handler + 执行循环 + 内建函数派发 |
| `src/env.rs` | 伪 window / document / navigator / screen / performance / storage / DOM |
| `src/token.rs` | Profile、config 25 字段、FNV-1a PoW、requirements / enforcement token |
| `src/fingerprint.rs` | 设备指纹生成器：UA / client hints / 屏幕 / 时区 / 语言 / 硬件，一次注册一套 |
| `src/mint.rs` | 组合入口：challenge + p + profile → `t` / `so` |
| `src/flow/` | 注册流程：HTTP、授权、邮箱取码、OTP、TOTP、SQLite |
| `src/ffi.rs` | C ABI（`cdylib`），给 Python ctypes / C# / Go 调用 |
| `src/main.rs` | CLI：`mint` / `register` |
| `tools/mock_mail.py` | 自建邮箱服务参考实现（mock），用来验证邮箱契约 |

## 构建

> ⚠️ **必须用 `build.ps1` 构建**（不要直接 `cargo build`）。
>
> 传输层是 `wreq`（BoringSSL / `btls`），构建时要**现场编译 BoringSSL**：
>
> - MSVC（VS2022 "使用 C++ 的桌面开发"）+ Windows SDK → `vcvars64.bat`
> - **nasm**（BoringSSL 的汇编模块）
> - **Strawberry Perl**（BoringSSL 的生成脚本）
> - **LLVM / libclang**（`btls-sys` 的 bindgen，需要 `LIBCLANG_PATH`）
>
> 普通 PowerShell 里直接 `cargo build` 会挂在 `btls-sys` 的 bindgen 或 `cl.exe` 上。
> `build.ps1` 会自己 `call vcvars64.bat`、导入环境变量、设置 `LIBCLANG_PATH` 与 `PATH` 再跑 cargo。
> 脚本里 `$VcVars` / `$LlvmDir` 两个路径是按常见安装位置写的，装到别处就改这两行。

```powershell
# 构建（唯一受支持的入口）
.\build.ps1

# 跑测试（同样需要 MSVC 环境，所以也走脚本）
.\build.ps1 -Test

# 额外参数透传给 cargo
.\build.ps1 --bin tls_probe

# 离线：用样例 challenge 产出 t
.\target\release\sentinel-rs.exe mint --file sample_challenge.json

# 注册（默认 dry-run，只打印请求计划）
.\target\release\sentinel-rs.exe register -n 1
```

依赖版本是钉死的：`wreq = "=0.16.5"` + `wreq-util = "=0.2.1"`（`wreq` 6.x / `wreq-util` 3.x 的组合目前编不过；
0.2.1 相对 0.2.0 修了 zstd 的安全公告，API 不变）。
默认 TLS emulation 是 `wreq_util::Emulation::Chrome149`，可用 `TURB_WREQ_EMULATION` 覆盖
（`Chrome149` / `Chrome148` / `Firefox148` …，大小写与 `_`/`-` 不敏感）：

```powershell
$env:TURB_WREQ_EMULATION = "Chrome148"
.\target\release\sentinel-rs.exe register --preflight --proxy socks5h://127.0.0.1:1080
```

自检指纹（打印 `ja3_hash` / `ja4`）：

```powershell
.\target\release\tls_probe.exe --proxy socks5h://127.0.0.1:1080
```

## 配置

`register` 默认 **dry-run**：只构造并打印请求计划，**不联网、不注册、不发邮件**。
只有显式设置 `SENTINEL_LIVE_REGISTER=1`（或传 `--live`）才会走真实链路。

| 变量 | 说明 | 缺省 |
| --- | --- | --- |
| `SENTINEL_LIVE_REGISTER` | `1` 才真的联网注册 | `0`（dry-run） |
| `SENTINEL_COUNT` / `REGISTER_COUNT` | 批量数量 | `1` |
| `SENTINEL_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` | 代理（`host:port` 或 `scheme://[user:pass@]host:port`） | 直连 |
| `REG_MAIL_API_BASE_URL` | 邮箱取码 API 基地址（必填，`https://`） | 无 → 不能 `--live` |
| `REG_MAIL_API_TOKEN` | 邮箱 API bearer token（可选） | 空 → 不发鉴权头 |
| `REG_MAIL_ALLOW_INSECURE` | `1` 放行回环 `http://`（本地自建 / mock） | `0` |
| `SENTINEL_ENABLE_2FA` | 注册后 enroll + activate TOTP | `1`（默认开启；`0/false/off` 关闭） |
| `OTP_MAX_WAIT` / `OTP_POLL_INTERVAL` | 取码等待上限 / 轮询间隔（秒） | `180` / `3` |
| `SENTINEL_DB_PATH` | SQLite 路径 | `data/sentinel-rs.db` |
| `SENTINEL_USER_AGENT` / `SENTINEL_ACCEPT_LANGUAGE` | 显式指定 UA / 语言；**给定时不做随机指纹** | 每次注册随机生成（见下节） |
| `SENTINEL_FP_SEED` | 设备指纹随机种子；给定则确定性生成 | 空 → 系统随机 |
| `SENTINEL_FP_COUNTRY` | 强制指纹区域（`JP` / `GB` / `DE` …） | 空 → 全表随机 |
| `SENTINEL_LOG` | `trace` / `debug` / `info` / `warn` / `error` / `off` | `info` |

### 代理

`--proxy` 或 `SENTINEL_PROXY`；支持 `socks5h://host:port`、`http://user:pass@host:port`，
也接受代理池导出格式 `host:port:user:pass`（按 **SOCKS5** 解析，与池子同语义）。
裸 `host:port` 仍按 HTTP 解释（本地 Clash / tinyproxy 的老用法不受影响）。
需要**真浏览器级 TLS 指纹**，所以不要指望直连能稳定过 Cloudflare。

### 一次性看链路（不消耗邮箱）

```powershell
.\target\release\sentinel-rs.exe register --preflight --proxy socks5h://127.0.0.1:1080
```

只跑 warmup → signin → authorize init，用来确认会话能不能建立。

### 完整注册

```powershell
$env:SENTINEL_LIVE_REGISTER="1"
$env:REG_MAIL_API_BASE_URL="https://your-mail-service.example/api/v1"
$env:REG_MAIL_API_TOKEN="<你的 token，可留空>"
$env:OTP_MAX_WAIT="120"; $env:OTP_POLL_INTERVAL="3"
.\target\release\sentinel-rs.exe register -n 1 --live --proxy "socks5h://127.0.0.1:1080"
```

## 设备指纹

每次注册都会**现场抽一套随机但自洽**的浏览器画像（`src/fingerprint.rs`），不再用写死的
`Chrome/145` + `"Windows"`。一次注册里，下面这些值全部由同一份
`DeviceFingerprint` 派生，所以 HTTP 头、sentinel token 里的 `profile` 块、
TLS/HTTP2 emulation 三处永远一致：

| 维度 | 规则 |
| --- | --- |
| 浏览器版本 | 只从 `145.0.0.0` / `146.0.0.0` / `149.0.0.0` 里选，且 `emulation` 必须是同档位（`Chrome145/146/149`）；UA 与 `sec-ch-ua` 的版本号必须一致。**这三档是线上跑通的组合，不要往上顶**（上游 `wreq-util` 最高也只出到 `v149` 档；真机 HAR 已是 `Chrome/158`，等上游补档再说） |
| 平台 | 二选一：Windows（`Windows NT 10.0; Win64; x64` / `"Windows"` / `Win32`）或 macOS（`Macintosh; Intel Mac OS X 10_15_7` / `"macOS"` / `MacIntel`） |
| 时区 ↔ 语言 | 只从同一行区域画像里取，绝不交叉组合（`Asia/Tokyo→ja-JP`、`Asia/Shanghai→zh-CN`、`America/New_York→en-US`、`Europe/London→en-GB`、`Europe/Berlin→de-DE`、`Asia/Singapore→en-SG`、`Australia/Sydney→en-AU` …） |
| 屏幕 / dpr | 平台各自的常见组合（`1366x768` … `3840x2160`），`screen_height >= 700`，dpr ∈ {1.0, 1.25, 1.5, 2.0} 且与屏幕匹配 |
| 硬件 | `hardware_concurrency ∈ {4,8,12,16}`、`device_memory ∈ {4,8,16}` |
| fingerprint_id | `fp_` + 16 位 base62，完全本地派生，不依赖任何外部指纹服务 |

`accept-language` 由主语言派生：`ja-JP` → `ja-JP,ja;q=0.9,en;q=0.8`，英语系则是
`en-US,en;q=0.9`。

`sec-ch-ua` 不是手拼的：每个大版本的真机品牌串在 `src/fingerprint.rs::KNOWN_SEC_CH_UA` 里
（GREASE 段每隔几个大版本就换一次品牌名/版本/顺序，手写必错）。表里的值有两个来源——
`145/146/149` 逐字抄自 `wreq-util` 对应档位的 profile 字面量，`158` 抄自真机 HAR。
从浏览器 HAR 重新抽一遍口径：

```powershell
python tools/har_fingerprint.py C:\path\to\chatgpt.com.har   # 打印 UA / sec-ch-ua / 版本头
```

### 三个环境变量

| 变量 | 作用 |
| --- | --- |
| `SENTINEL_FP_SEED` | 给定则**确定性生成**：同 seed 得到完全相同的一套指纹（含 `fingerprint_id`），方便复现线上画像 / 回归测试 |
| `SENTINEL_FP_COUNTRY` | 强制区域，如 `JP`（大小写不敏感）。时区、语言、屏幕倾向都跟着该区域走；未知国家回退到全量随机 |
| `SENTINEL_USER_AGENT` / `SENTINEL_ACCEPT_LANGUAGE` | 显式覆盖：**此时完全不随机**，UA / 语言按你给的值走（旧行为）；`SENTINEL_ACCEPT_LANGUAGE` 单独设置同样会关掉随机 |

```powershell
# 同 seed 可复现：连跑两次，指纹（含 fp= 后面的 id）完全一样
$env:SENTINEL_FP_SEED="demo-seed"; .\target\release\sentinel-rs.exe register -n 1
$env:SENTINEL_FP_SEED="demo-seed"; .\target\release\sentinel-rs.exe register -n 1

# 强制日本画像 + 随机 seed：每次都是 Asia/Tokyo / ja-JP，但屏幕/硬件/版本会变
Remove-Item Env:SENTINEL_FP_SEED
$env:SENTINEL_FP_COUNTRY="JP"; .\target\release\sentinel-rs.exe register -n 1
```

`register` 的配置打印里有一行「指纹」，格式是
`<版本> / <平台> / <时区> / <屏幕>/<dpr> / fp=<id>`；真实注册时日志还会打出
`[fp] … ua=<本次实际使用的 UA>`，可以直接对照。多账号（`-n > 1`）**每个账号各生成一套**，
配置打印那一行显示的是"每账号独立生成"。

## 控制台

一个零依赖的本地看板，包含账号池、邮箱池、代理池和注册页：

```powershell
# 先把示例文件复制成自己的（mail.txt / proxy.txt 已被 .gitignore 忽略，不会进仓库）
copy mail.example.txt  mail.txt
copy proxy.example.txt proxy.txt

# 首次/代码更新后需要 --build；web 镜像内已经带 sentinel-rs 二进制
# 同时启动本地 mock 邮箱（mail）和默认 dry-run 的 sentinel 服务
docker compose up -d --build
# 打开 http://127.0.0.1:8790

# 或者直接用本机 Python（需要先构建 target/release/sentinel-rs）
python web/app.py --port 8790
```

- **账号池页顶部**展示三个统计：账号数量、试用数量、失效数量；
- **注册页**支持直接提交 `email----code_url` 邮箱条目和数量/并发/2FA/
  取码超时/指纹区域/seed/log 等参数；代理自动使用代理池页面已启用的代理。
  默认 dry-run，选择 live 并二次确认后才真实建号；提交后后台调用
  `sentinel-rs register`，页面实时显示任务状态和日志；
- **账号池**显示套餐（`plan_type` / `plan_display_name`）和**优惠**：`eligible_promo_campaigns`
  （外层 key 是计划名 `plus` / `go`，真正的活动 id 在 `value.id`，折扣和时长在
  `value.metadata.discount.percentage` / `metadata.duration`）、`applied_discounts`、
  `discount`、`promo_data`、`trial` 统一归一成结构化列表，落 `accounts.discounts_json`，
  页面直接渲染成标签：`plus-1-month-50-pct-off` → `Plus 1个月 -50%`，
  `plus-1-month-free` / 100% 折扣 → `Plus 1个月 免费`，1 / 2 / 3 个月并列成多个 chip，
  -50% 及以上的标黄；悬停看接口原文 title、活动 id 和资格到期时间，标签按
  「折扣力度 → 时长」排。免费试用单独一个蓝色 chip；
  顶部「有优惠」卡片点一下只筛出带真折扣的号（不含免费试用）；
  另保留 `is_trial` 显示「试用中」。支持单号或一键刷新，刷新提示里会带出优惠标签；
  控制台可把账号标记为失效或恢复，标记只写 `accounts.disabled`，不删除账号；
- **套餐刷新走代理池**（按账号序号取启用中的代理，死代理顺延下一条，最多 2 条；
  401/403/404 是 token 问题，不换代理重试），代理池为空时直接报错、**不回落到直连**；
  单号刷新从池里随机起步、最多试 5 条，但整次调用有 40s 服务端预算（前端等 60s），
  预算用完直接返回 504，不会出现「浏览器先断、服务端还在跑」；单次真实开销约 13 KB
  （见下「流量开销」）；
- **刷新失败的响应**：单号接口直接回非 2xx + `{"error": "...", "code": "...", "detail": "..."}`
  ——`409 account_no_token / account_disabled / token_revoked` 是账号状态问题，
  `502 proxy_unreachable / upstream_error` 是出口/上游问题，`504 refresh_timeout` 是预算用完，
  `detail` 保留上游原文（比如 `token_revoked`）。批量刷新在提交时就校验代理池和可刷账号，
  没有目标直接 400 `no_target`，不再建一个 0 目标的任务；运行期失败按号记在任务日志里；
- **access_token 自动续期**：at 只有 10 天有效期，`session cookie` 有 3 个月。刷新前先本地读
  JWT 的 `exp`，过期就直接用该号的 cookie 打 `POST https://chatgpt.com/api/auth/session`
  换新 at（省掉一次 401 往返）；刷新途中拿到 401/403/404 也会再换一次并重试。续期成功的 at
  立刻写回 `accounts.access_token`，下次直接用。续期后仍 401 说明该号的 OAuth token 已被
  服务端 **revoked**（`token_revoked`），只能拿密码 + TOTP 走 `relogin` 重新登录；
  任务日志和完成提示都会显示「续期 N 个 at」；
- **一键刷新是后台任务**（`POST /api/accounts/refresh` 立刻返回 202 + 任务 id）：
  并发 8 个号、每号单独提交，进度用 `GET /api/accounts/refresh/status?id=` 轮询，
  按钮实时显示 `停止（12/889）`，点击即调 `POST /api/accounts/refresh/stop`；
  刷新中重复提交会 409，已标记失效或没有 token 的号自动跳过；页面刷新后会自动接回
  还在跑的任务。**不要再用同步循环**：几千个号串行跑会长时间占住写锁，
  别的请求 15s 后全部 `database is locked`；
- **代理池**在页面上增删/启停，落 SQLite `proxy_pool` 表；注册任务自动读取表里启用的代理；
  「覆盖代理池」直接用文本框内容覆盖，「从 proxy.txt 覆盖」读取挂载文件；
  文件里没有有效代理时不会清空现有代理池；
- 邮箱池会自动和账号池对账，标出"已注册 #id"与 2FA 状态；
- 数据来源：`data/sentinel-rs.db`（账号 + 代理池）、`mail.txt`（邮箱池）、`proxy.txt`（代理池种子）；
  可用 `SENTINEL_DB_PATH` / `MAIL_FILE` / `PROXY_FILE` / `SENTINEL_BIN` 覆盖路径；
- 前端只拿到脱敏后的 token / TOTP / 代理账号，明文不出后端；页面 15 秒自动刷新。

## 导入已有账号

`accounts` 表里**只有 `email` 是必填**（`NOT NULL UNIQUE`），其余列都有默认值。
按功能分三组：

| 分组 | 列 | 说明 |
| --- | --- | --- |
| 导入必须 | `email` | 唯一键，重复按 upsert 处理 |
| 想让号「能用」 | `access_token` | 套餐刷新、2FA 补绑都靠它；没有它这个号只能看不能操作 |
| 可选 | `totp_secret` | base32（可不带 `=` 填充）；有它才能取码 / 补绑 2FA |
| 可选 | `password` | `sentinel-rs 2fa` 遇到 `recent_auth_required` 时要重新登录 |
| 可选 | `cookies` | 仅留档，控制台不消费 |
| 可选 | `status` | `registered` / `registered_no_token` / `pending_otp` / `pending`；不给则按有无 token 自动判 |
| 可选 | `created_at` / `updated_at` | unix 秒；不给填当前时间 |
| 控制台自动补 | `plan_type` / `plan_display` / `is_trial` / `trial_state` / `eligible_new_user` / `has_discount` / `discount_summary` / `discounts_json` / `plan_updated_at` | 由「刷新套餐」写入，**不要手工填**，`discounts_json` 写坏了 `/api/summary` 会直接 500 |
| 控制台私有 | `id` / `disabled` | `id` 自增；`disabled=1` 表示标记失效（刷新会跳过） |

用 `tools/import_accounts.py` 导入（CSV / TSV / JSONL 都行，默认只预演）：

```powershell
python tools/import_accounts.py my-accounts.csv            # 预演：报新增/更新多少条
python tools/import_accounts.py my-accounts.csv --apply    # 落库
python tools/import_accounts.py accounts.jsonl --db data/sentinel-rs.db --apply
```

CSV 表头（顺序随意，多余列忽略，`mail` / `token` / `totp` / `2fa` 等别名都认）：

```csv
email,access_token,totp_secret,password,cookies
a@b.com,eyJhbGciOiJIUzI1NiJ9....,JBSWY3DPEHPK3PXP,hunter2,
```

没有表头的文件用 `--cols` 按位置指定（`email----xxx` 这种 `----` 分隔的先换成逗号/制表符）：

```powershell
python tools/import_accounts.py dump.tsv --cols "email,password,token" --apply
```

- 空值不会覆盖库里已有的值：导入表少一列不会把 token / 2FA 擦掉；`created_at` 只在新增时写；
- 邮箱非法、TOTP 不是 base32 的行会带行号跳过，不会中断整批；
- 文件内重复邮箱只留最后一条；整个导入一个事务，失败回滚；
- 导入完点一次「刷新套餐」补 `plan_*` / 优惠，缺 2FA 的号用 `sentinel-rs 2fa` 补绑。

## 套餐刷新的流量开销

本地起一个计数中继（`客户端 → 127.0.0.1 计数端口 → 代理 → chatgpt.com`）量原始 TLS 字节，
8 个号实测（含 2 个带优惠的）：

| 环节 | 上行 | 下行 |
| --- | --- | --- |
| 建连接（CONNECT + TLS 握手 + 证书链） | ≈ 1.8 KB | ≈ 4.8 KB |
| 请求（`Authorization: Bearer <token>` 占 2 KB） | ≈ 2.3 KB | — |
| 响应（响应头 + gzip 体 1.8~2 KB） | — | ≈ 4.1~4.6 KB |
| **合计** | **≈ 4.1 KB** | **≈ 9.3 KB** |

**一个号一次查询 ≈ 13.6 KB**（889 个号全量 ≈ 11 MB，实测 9.5 分钟跑完）。

- 控制台按 `cost_bytes = 请求 + 响应 + 6600`（建连接固定成本）记，与实测误差 ±5%，
  刷新结束的提示里会显示总流量（`GET /api/accounts/refresh/status` 的 `bytes` 字段）；
- `body_bytes` 只是 gzip 响应体（约 2 KB），**不是真实流量**，别拿它当计费依据；
- 每次查询都新建连接，握手占了将近一半（6.6 / 13.6 KB）。同一个号反复刷、或者要给上千个号
  补数据时，复用隧道（keep-alive）能把单号开销压到 ≈ 7 KB；
- 代理解析失败/超时也会吃流量：失败一般停在 CONNECT 阶段（几百字节），
  但如果卡在 TLS 之后，一次就是小半次完整请求。

## 已注册账号补绑 2FA

已注册的号想补 TOTP，不用重跑注册：

```powershell
.\target\release\sentinel-rs.exe 2fa              # 处理库里全部账号
.\target\release\sentinel-rs.exe 2fa --email a@b.c # 只处理一个
docker run --rm -v ./data:/data sentinel-rs:local 2fa
```

- 需要库里同时有 `access_token` 和密码（注册时都写了）；
- 服务端对 enroll 有 `recent_auth_required` 门槛：代码会自动用密码走一遍
  `authorize → password/verify` 重新登录，再 enroll → activate，最后把 secret 写回库；
- 已经绑过的会跳过（secret 取不回来，重复 enroll 只会报错）。

## 邮箱 API 契约

邮箱层只认下面这一个 HTTP 契约，服务端可以是任何实现（自建服务、云函数、现成临时邮箱服务的包装）。
`src/flow/email.rs` 是唯一实现，没有其它邮箱凭据来源。

### 固定邮箱（不领新地址）

手上已经有一个能收信的地址、且它有现成的取码接口时，直接给一行：

```powershell
$env:REG_MAIL_ENTRY="your-name@example.com----https://mail.example.com/api/v1/mail/recent?api_key=xxx"
```

**批量**（一个号一条，第 i 个账号用第 i 条）：

```powershell
# mail.txt 每行一条，空行和 # 注释忽略
$env:REG_MAIL_ENTRY_FILE="D:\path\to\mail.txt"
$env:SENTINEL_COUNT="10"
```

- 分隔符是 **4 个连字符**（邮箱里的 `+` / `-` 不受影响，取码地址的查询串原样保留）；
- 设了就**跳过 `POST /mailboxes`**，用这个地址注册、从这个 `code_url` 轮询取码；
- 与 `REG_MAIL_API_BASE_URL` 同时存在时以本项为准；邮箱数量必须 ≥ 注册数量；
- 取码地址必须是 `https://`（回环 `http://` 仍需 `REG_MAIL_ALLOW_INSECURE=1`）；
- 文件可用 UTF-8（带不带 BOM 都行，解析时会剥掉）。

### 代理池（一个号一个出口）

三种来源，优先级从高到低：

1. `SENTINEL_PROXY_POOL`：内联，`;` 分隔；
2. `SENTINEL_PROXY_POOL_FILE`：文件，每行一条；
3. **SQLite `proxy_pool` 表**：控制台里配的那份（只取 `enabled=1`）——两处都没配时自动生效。

```powershell
$env:SENTINEL_PROXY_POOL_FILE="D:\path\to\proxy.txt"   # 每行一条
# 或直接内联：$env:SENTINEL_PROXY_POOL="host:port:user:pass;host:port:user:pass"
```

支持三种行格式：`host:port`、`host:port:user:pass`、`scheme://[user:pass@]host:port`。
第 i 个账号用第 i 条代理（条数不够按取模轮转）；不配代理池则用 `SENTINEL_PROXY`。

> **`host:port:user:pass` 默认按 SOCKS5（`socks5h://`，代理侧解析域名）解释。**
> 这类池子导出（例如 `us.rrp.bestgo.work:10000:USER-zone-...-session-xxx:pw`）绝大多数是
> SOCKS5 + RFC1929 用户名密码认证。早期版本这里硬拼成 `http://`，等于拿 HTTP CONNECT
> 去敲 SOCKS5 端口——对方在等二进制握手，永远不回包，warmup 会 12 次全超时（约 368s）。
> 如果某家确实是 HTTP 代理，写成 `http://user:pass@host:port` 显式声明即可。

### 环境变量

| 变量 | 必需 | 说明 |
| --- | --- | --- |
| `REG_MAIL_ENTRY` | 二选一 | 固定邮箱 `email----code_url`，跳过领邮箱 API |
| `REG_MAIL_API_BASE_URL` | 二选一 | 领邮箱模式基地址，**必须 `https://`**。本地自建 / mock 用 `http://127.0.0.1:PORT/...` 时必须同时设置 `REG_MAIL_ALLOW_INSECURE=1`（只放行回环地址，其它 `http://` 一律拒绝） |
| `REG_MAIL_API_TOKEN` | 否 | 非空时每个请求带 `Authorization: Bearer <token>`；留空则不发鉴权头 |
| `REG_MAIL_ALLOW_INSECURE` | 否 | `1`/`true`/`yes`/`on` 才放行回环 `http://`（本地 mock 的逃生门） |

### 端点

**1）领邮箱 —— `POST {base}/mailboxes`**

请求体可选 `{"local_part": "...", "subdomain": "..."}`（服务端可忽略），成功返回 `201`：

```http
HTTP/1.1 201 Created
Content-Type: application/json

{"email": "xxx@your-domain", "code_url": "https://..."}
```

- `email` 必须含 `@`；
- `code_url` 必须是 `https://`（`REG_MAIL_ALLOW_INSECURE=1` 时也接受回环 `http://`）；
- 其它状态码按失败处理，响应体里的 `error` 字段会进日志（截断 200 字符）。

**2）取验证码 —— `GET {code_url}`**

两种响应都认，自动按正文判断（以 `{` / `[` 开头按 JSON，否则按 HTML）。

**HTML 取码页**，**最新在前**，每封邮件一张卡片：

```html
<article>
  <div class="meta">时间：2026-10-29 10:00:00</div>
  <div class="code">123456</div>
</article>
```

**JSON 邮件接口**（任意嵌套，数组顺序即"最新在前"），例如：

```json
{"code":0,"data":[{"subject":"Your verification code","content":"Enter this code: 123456","created_at":"2026-10-29 10:00:00"}]}
```

客户端只看两样东西：

- 时间字段（`time` / `date` / `created_at` / `timestamp` …，格式 `YYYY-MM-DD HH:MM:SS`、ISO、
  10 位秒或 13 位毫秒 unix 时间戳）；带时间的条目要求时间 ≥ 发码时刻（5 秒容差），用来过滤旧码；
- 验证码文本（`code` / `otp` / `content` / `body` / `text` / `html` / `subject` 等，
  HTML 则是 `class="code"`），从中取第一个 6 位数字（前后不能紧邻数字）。
  没有时间字段的条目按"首次出现"判定（发码前已存在的码会被忽略）。

**3）可选自检 —— `GET {base}/health`**

`{"ok": true}`。只在 dry-run 的请求计划里出现，**不参与注册链路**，服务端可以不实现。

### 最简示例

一个能跑的最小服务端（完整带日志/注入/鉴权的版本见 `tools/mock_mail.py`）：

```python
import json, random
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

INBOX = {}  # mailbox_id -> [卡片 HTML, ...]

def card(code):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    return f'<article><div class="meta">时间：{ts}</div><div class="code">{code}</div></article>'

class Handler(BaseHTTPRequestHandler):
    def _send(self, status, body, ctype="application/json"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):                      # POST /api/v1/mailboxes
        mid = f"{random.randrange(10**10):010d}"
        INBOX[mid] = [card(f"{random.randrange(10**6):06d}")]   # 真发码后 append 新卡片
        self._send(201, json.dumps({
            "email": f"u{mid}@your-domain",
            "code_url": f"http://127.0.0.1:8899/api/v1/inbox/{mid}",
        }))

    def do_GET(self):                       # GET /api/v1/inbox/<id> | /api/v1/health
        if self.path.endswith("/health"):
            return self._send(200, '{"ok": true}')
        mid = self.path.rsplit("/", 1)[-1]
        body = "<!doctype html>" + "".join(INBOX.get(mid, []))
        self._send(200 if mid in INBOX else 404, body, "text/html; charset=utf-8")

ThreadingHTTPServer(("127.0.0.1", 8899), Handler).serve_forever()
```

### 自建 / 本地联调

```powershell
# 窗口 1：起 mock（内存邮箱，不连任何真实服务）
python tools/mock_mail.py --port 8899

# 窗口 2：指向 mock（必须开逃生门，因为是 http:// 回环）
$env:REG_MAIL_ALLOW_INSECURE="1"
$env:REG_MAIL_API_BASE_URL="http://127.0.0.1:8899/api/v1"
$env:REG_MAIL_API_TOKEN="test"       # mock 用 --token test 才会校验
$env:SENTINEL_LIVE_REGISTER="1"
$env:OTP_MAX_WAIT="30"
.\target\release\sentinel-rs.exe register -n 1 --live --proxy "socks5h://127.0.0.1:1080"
```

mock 会打印每次 `新建邮箱`，客户端日志里能看到 `[email] 已领取邮箱` / `[email] 已取得验证码`。
因为 `@mock-mail.local` 不是真能收信的域名，链路会停在真正的 OpenAI 注册步骤上 ——
**这正好用来确认"邮箱层换成了通用契约且仍然工作"**。

## 已知限制

- `oauth/token` 这一步返回 `401 invalid_client` 属**预期**：`client_id` 是占位值，且 authorization code
  已被 NextAuth 消费。`access_token` 实际取自 `chatgpt.com/api/auth/session`。
- 没有"重新登录 / 刷新 token"子命令，本工具只做注册。
- `--preflight` 之外的 live 链路依赖真实代理与邮箱服务；dry-run 之外的任何网络行为都需要自己配置。
- Sentinel token 生成完全离线，但服务端 challenge 会变；只有 dry-run 计划里的 `p` 是占位符。
- SQLite 里存的是明文密码与 TOTP secret，自己保管好。

## 测试

```powershell
.\build.ps1 -Test                       # cargo test --release
python -m unittest discover -s tests -p "test_web_refresh.py" -v   # 控制台刷新接口的失败语义
```

覆盖：OTP 提取与卡片解析、TOTP 已知向量、SQLite upsert、配置解析、请求构造、dry-run 计划完整性、
邮箱契约解析（含 `http://` 回环逃生门）。全部离线，不联网。

其余对拍 / 探针脚本在 `tools/`（`compare.py`、`so_compare.py`、`token_parity.py`、`tls_probe` 等），
说明见 `tools/README.md`。

## 免责声明

本项目**仅供学习与研究**：用于理解浏览器侧反自动化 VM、TLS 指纹、注册流程的工程实现。

- 请遵守目标服务的**服务条款**与当地法律，不要用于批量注册、滥用、绕过风控或任何商业用途；
- 由使用者自行承担使用后果，作者不提供任何担保，也不对账号封禁、数据丢失等负责；
- 不要把本项目用于任何未经授权的系统。

如果你只是想验证实现细节，请使用离线 `mint` 与 `register`（dry-run），它们不产生任何网络请求。
