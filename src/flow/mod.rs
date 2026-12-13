//! 注册流程骨架（离线可编译 / 可单测 / 默认不联网）。
//!
//! 分层（每层都先产出纯数据，HTTP 只负责发送，方便离线单测）：
//!   * [`sentinel`] —— sentinel token 源（requirements → /sentinel/req → t → so）
//!   * [`auth`]  —— auth.openai.com 的请求构造 + 响应解析（含 workspace/oauth 段）
//!   * [`email`] —— 通用邮箱取码 API 客户端（纯 HTTP 契约，见该模块文档）
//!   * [`otp`]   —— 从邮件正文 / 取码页 HTML 提取 6 位验证码
//!   * [`twofa`] —— TOTP（RFC 6238）+ mfa enroll/activate 请求构造
//!   * [`store`] —— rusqlite 建表 + 账号落库
//!   * [`http`]  —— 传输层（wreq/BoringSSL，Chrome TLS+HTTP2 指纹；cookie jar / 重试 / 代理）
//!
//! ### 安全边界
//! [`RegisterConfig::dry_run`] 默认 `true`：dry-run 只构造并打印请求计划，
//! **不发任何网络请求、不注册、不发邮件、不写真实凭证**。只有显式设置
//! `SENTINEL_LIVE_REGISTER=1` 才会走真实链路。
//!
//! ### 顺序（对齐 `协议/auth_flow.py`）
//! `warmup（GET chatgpt.com/api/auth/csrf，种 oai-did）→ signin/openai（拿带
//! login_hint 的 authorize URL）→ auth_oauth_init（浏览器头 GET authorize + 跟随
//! 重定向，建立会话 state）→ 落地 URL 判定 signup/existing → GET
//! create-account/password → user/register（设密码）→ GET email-otp/send → 邮箱取码
//! → email-otp/validate → create_account → workspace/select → 跟随重定向拿 callback
//! code → chatgpt session → oauth/token 换 access_token →（可选）mfa enroll/activate
//! → 落库`
//!
//! ⚠️ **不再**用 `POST authorize/continue` 建立会话：Python 侧那个 POST 现在 0 次
//! 调用，邮箱靠 signin 的 `login_hint` 透传进 authorize URL。裸头（只发
//! Accept/Referer/UA）实测 409=3/6，补齐 client hints + 整组 `Sec-Fetch-*` 后 409=0。
//!
//! 每个需要 sentinel 的步骤前都会插一段 [`sentinel`] 生成（requirements →
//! `/backend-api/sentinel/req` → `mint_t` →（必要时）`mint_so`）。

pub mod auth;
pub mod authorize;
pub mod email;
pub mod http;
pub mod otp;
pub mod sentinel;
pub mod store;
pub mod twofa;

use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use tracing::{debug, info, warn};

use crate::fingerprint;

/// 环境变量前缀：`SENTINEL_*`。
pub const ENV_PREFIX: &str = "SENTINEL_";

/// 内置 UA：只在**显式覆盖指纹**（未启用随机指纹）时使用。
///
/// 版本与 [`fingerprint::BROWSER_VERSIONS`] 里的 145 档一致（保持线上跑通的组合，不往上顶）。
pub const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
     Chrome/145.0.0.0 Safari/537.36";

/// 内置 `accept-language`：与 [`DEFAULT_USER_AGENT`] 配套，同上。
pub const DEFAULT_ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9";

// ─────────────────────────── 配置 ───────────────────────────

/// 注册流程配置：全部来自环境变量 / `.env`。
///
/// | 变量 | 含义 | 缺省 |
/// |---|---|---|
/// | `SENTINEL_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` | 代理（`host:port` 或 `http://user:pass@host:port`） | 直连 |
/// | `REG_MAIL_ENTRY` | 固定邮箱 `email----code_url`（跳过领邮箱 API） | 空 → 走领邮箱 API |
/// | `REG_MAIL_API_BASE_URL` | 邮箱 API 基地址（领邮箱模式必填，`https://`） | 未配置且无 `REG_MAIL_ENTRY` → 不能 `--live` |
/// | `REG_MAIL_API_TOKEN` | 邮箱 API bearer token（可选） | 空 → 不发鉴权头 |
/// | `REG_MAIL_ALLOW_INSECURE` | `1` 时放行回环 `http://`（本地自建 / mock） | `0` |
/// | `SENTINEL_ENABLE_2FA` | 注册后是否绑 TOTP | `false` |
/// | `SENTINEL_COUNT` / `REGISTER_COUNT` | 批量数量 | `1` |
/// | `SENTINEL_DB_PATH` | SQLite 路径 | `data/sentinel-rs.db` |
/// | `OTP_MAX_WAIT` / `OTP_POLL_INTERVAL` | 取码等待上限 / 轮询间隔（秒） | `180` / `3` |
/// | `SENTINEL_LIVE_REGISTER` | `1` 才真的联网注册 | `0`（dry-run） |
/// | `SENTINEL_USER_AGENT` / `SENTINEL_ACCEPT_LANGUAGE` | 指纹相关 | 内置 Chrome UA / `en-US,en;q=0.9` |
/// | `SENTINEL_FP_SEED` | 设备指纹随机种子（给定则同 seed 可复现） | 空 → 系统随机 |
/// | `SENTINEL_FP_COUNTRY` | 强制区域（`JP` / `GB` / `DE` …，见 [`fingerprint::REGIONS`]） | 空 → 全表随机 |
///
/// ### 设备指纹
///
/// 默认**每次注册现抽一套**自洽指纹（UA / client hints / 屏幕 / 时区 / 语言 / 硬件），
/// 见 [`fingerprint::DeviceFingerprint`]。一旦显式设置 `SENTINEL_USER_AGENT` 或
/// `SENTINEL_ACCEPT_LANGUAGE`，就**不再随机**（保持调用方给的那一套，旧行为）。
#[derive(Debug, Clone)]
pub struct RegisterConfig {
    pub proxy: Option<String>,
    pub email_api: Option<email::EmailApiConfig>,
    /// 固定邮箱列表（`REG_MAIL_ENTRY` / `REG_MAIL_ENTRY_FILE`），每条 `email----code_url`。
    /// 与 [`Self::email_api`] 同时存在时以本项为准；第 i 个账号用第 i 条。
    pub mail_entries: Vec<email::FixedMailbox>,
    /// 代理池（`SENTINEL_PROXY_POOL` / `SENTINEL_PROXY_POOL_FILE`），第 i 个账号用第 i 条
    /// （数量不够时按取模轮转）。为空则用 [`Self::proxy`]。
    pub proxy_pool: Vec<String>,
    pub enable_2fa: bool,
    pub count: usize,
    pub db_path: PathBuf,
    pub otp_max_wait_secs: u64,
    pub otp_poll_interval_secs: u64,
    pub user_agent: String,
    pub accept_language: String,
    /// 本次注册的设备指纹。`None` = 到 [`register_once`] 时按环境现生成（每账号一套）；
    /// `Some` = 调用方指定（CLI 打印/复现时也会预先写进来，保证"打印的 == 实际用的"）。
    pub fingerprint: Option<fingerprint::DeviceFingerprint>,
    pub dry_run: bool,
    /// 只跑 warmup → signin → authorize init（不领邮箱、不注册），验证会话建立。
    pub preflight: bool,
}

impl Default for RegisterConfig {
    fn default() -> Self {
        Self {
            proxy: None,
            email_api: None,
            mail_entries: Vec::new(),
            proxy_pool: Vec::new(),
            enable_2fa: true,
            count: 1,
            db_path: PathBuf::from("data/sentinel-rs.db"),
            otp_max_wait_secs: 180,
            otp_poll_interval_secs: 3,
            user_agent: DEFAULT_USER_AGENT.to_string(),
            accept_language: DEFAULT_ACCEPT_LANGUAGE.to_string(),
            fingerprint: None,
            dry_run: true,
            preflight: false,
        }
    }
}

impl RegisterConfig {
    /// 从进程环境变量读取（`.env` 由 `main` 里的 `dotenvy::dotenv()` 提前载入）。
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// 可注入的读取器：单测里用闭包喂假值，不污染进程环境。
    pub fn from_lookup<F>(lookup: F) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let get = |key: &str| {
            lookup(key)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };

        let count_raw = get("SENTINEL_COUNT").or_else(|| get("REGISTER_COUNT"));
        let count = match count_raw {
            Some(raw) => raw
                .parse::<usize>()
                .with_context(|| format!("SENTINEL_COUNT 解析失败（需要正整数）: {raw:?}"))?,
            None => 1,
        };
        if count == 0 {
            bail!("SENTINEL_COUNT 必须 >= 1（当前 {count}）");
        }

        let otp_max_wait_secs = parse_u64(&get, "OTP_MAX_WAIT", 180)?;
        let otp_poll_interval_secs = parse_u64(&get, "OTP_POLL_INTERVAL", 3)?.max(1);

        let proxy = get("SENTINEL_PROXY")
            .or_else(|| get("HTTPS_PROXY"))
            .or_else(|| get("https_proxy"))
            .or_else(|| get("ALL_PROXY"))
            .or_else(|| get("all_proxy"));
        if let Some(raw) = &proxy {
            http::normalize_proxy_url(raw).with_context(|| {
                format!("代理配置无法解析: {raw:?}（期望 host:port 或 scheme://host:port）")
            })?;
        }

        let email_api = email::EmailApiConfig::from_lookup(&lookup)?;
        let mail_entries = email::entries_from_lookup(&lookup)?;
        let db_path = get("SENTINEL_DB_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("data/sentinel-rs.db"));
        let proxy_pool = parse_proxy_pool(&get, &db_path)?;

        if !mail_entries.is_empty() && email_api.is_some() {
            warn!(
                "同时设置了 {} 和 {}，按固定邮箱执行（跳过领邮箱 API）",
                email::ENV_ENTRY,
                email::ENV_BASE_URL
            );
        }

        let dry_run = match get("SENTINEL_LIVE_REGISTER") {
            Some(v) => !matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
            None => true,
        };

        Ok(Self {
            proxy,
            email_api,
            mail_entries,
            proxy_pool,
            // 2FA 默认开启；显式 `SENTINEL_ENABLE_2FA=0/false/off/no` 才关。
            enable_2fa: match get("SENTINEL_ENABLE_2FA") {
                Some(v) => matches!(
                    v.to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                ),
                None => true,
            },
            count,
            db_path,
            otp_max_wait_secs,
            otp_poll_interval_secs,
            user_agent: get("SENTINEL_USER_AGENT")
                .unwrap_or_else(|| DEFAULT_USER_AGENT.to_string()),
            accept_language: get("SENTINEL_ACCEPT_LANGUAGE")
                .unwrap_or_else(|| DEFAULT_ACCEPT_LANGUAGE.to_string()),
            // 指纹默认推迟到 register_once 里按账号生成（`SENTINEL_FP_SEED` /
            // `SENTINEL_FP_COUNTRY` 在生成时读取）；显式 UA / 语言覆盖时不生成。
            fingerprint: None,
            dry_run,
            preflight: false,
        })
    }

    /// 调用方是否显式指定了 UA / 语言（此时**不做随机指纹**，保持旧行为）。
    ///
    /// 同时看两处：进程环境变量（`SENTINEL_USER_AGENT` / `SENTINEL_ACCEPT_LANGUAGE`）
    /// 和配置里的值本身（FFI 走 JSON 配置，不走进程环境）。配置里的值和内置默认
    /// 一样就视为"没覆盖"。
    pub fn has_ua_override(&self) -> bool {
        let env_set = |key: &str| {
            std::env::var(key)
                .ok()
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
        };
        env_set("SENTINEL_USER_AGENT")
            || env_set("SENTINEL_ACCEPT_LANGUAGE")
            || self.user_agent.trim() != DEFAULT_USER_AGENT.trim()
            || self.accept_language.trim() != DEFAULT_ACCEPT_LANGUAGE
    }

    /// 本次注册要用的设备指纹：显式注入了就用它，否则按环境现生成一套。
    ///
    /// 返回 `None` 表示"不随机"（显式 UA / 语言覆盖）。
    pub fn resolve_fingerprint(&self) -> Option<fingerprint::DeviceFingerprint> {
        if let Some(fp) = &self.fingerprint {
            return Some(fp.clone());
        }
        if self.has_ua_override() {
            return None;
        }
        Some(fingerprint::generate_from_env())
    }

    /// 把指纹投影到 UA / `accept-language`（token profile 与 HTTP 头共用同一份）。
    pub fn with_fingerprint(mut self) -> Self {
        if let Some(fp) = self.resolve_fingerprint() {
            self.user_agent = fp.user_agent.clone();
            self.accept_language = fp.languages.clone();
            self.fingerprint = Some(fp);
        }
        self
    }

    /// 指纹对应的 wreq TLS/HTTP2 emulation 档位；无指纹时返回 `None`（走 `http` 默认）。
    pub fn emulation_profile(&self) -> Option<wreq_util::Profile> {
        self.fingerprint
            .as_ref()
            .and_then(|fp| http::parse_emulation(&fp.emulation))
    }

    /// 按配置造 auth 请求构造器（有指纹就把 client hints 一并对齐）。
    fn auth_builder(&self, device_id: &str) -> auth::AuthRequestBuilder {
        let builder = auth::AuthRequestBuilder::new(
            &self.user_agent,
            &self.accept_language,
            device_id,
        );
        match &self.fingerprint {
            Some(fp) => builder.with_fingerprint(fp),
            None => builder,
        }
    }

    /// 第 `index` 个账号用的代理：代理池轮转优先，否则全局 `SENTINEL_PROXY`。
    pub fn proxy_for(&self, index: usize) -> Option<String> {
        if self.proxy_pool.is_empty() {
            return self.proxy.clone();
        }
        Some(self.proxy_pool[index % self.proxy_pool.len()].clone())
    }

    /// 第 `index` 个账号用的固定邮箱。`None` = 走领邮箱 API。
    pub fn mailbox_for(&self, index: usize) -> Option<&email::FixedMailbox> {
        if self.mail_entries.is_empty() {
            None
        } else {
            self.mail_entries.get(index % self.mail_entries.len())
        }
    }

    /// 真实链路必须有的东西；dry-run 不做强制（沙箱里也能跑 `register -n 1`）。
    pub fn require_live_prerequisites(&self) -> Result<()> {
        // 固定邮箱是一个号一条：数量不够就别跑，跑到一半撞"已有账号"更亏。
        // 放在这里而不是 from_lookup，是因为 `-n/--count` 是解析完配置后才覆盖 count 的。
        if !self.mail_entries.is_empty() && self.count > self.mail_entries.len() {
            bail!(
                "固定邮箱只有 {} 个，注册数量 {} 超出；请补齐 {}（每行一条 email----code_url）\
                 或把 -n 调成 {}",
                self.mail_entries.len(),
                self.count,
                email::ENV_ENTRY_FILE,
                self.mail_entries.len()
            );
        }
        if self.dry_run {
            return Ok(());
        }
        if self.email_api.is_none() && self.mail_entries.is_empty() {
            bail!(
                "缺少邮箱配置：设置 {}（固定邮箱，格式 email----code_url），\
                 或 {}（领邮箱 API，必填，https://）；\
                 需要鉴权时再设 {}；本地自建 / mock 服务另需 {}",
                email::ENV_ENTRY,
                email::ENV_BASE_URL,
                email::ENV_TOKEN,
                email::ENV_ALLOW_INSECURE
            );
        }
        Ok(())
    }
}

fn parse_u64(get: &dyn Fn(&str) -> Option<String>, key: &str, default: u64) -> Result<u64> {
    match get(key) {
        Some(raw) => raw
            .parse::<u64>()
            .with_context(|| format!("{key} 解析失败（需要非负整数）: {raw:?}")),
        None => Ok(default),
    }
}

/// 代理池：`SENTINEL_PROXY_POOL`（换行 / 分号分隔）+ `SENTINEL_PROXY_POOL_FILE`（每行一条）。
///
/// 两处都没配时，自动从 SQLite 的 `proxy_pool` 表读**启用中**的代理——也就是
/// 控制台里配的那份，注册时直接生效。
fn parse_proxy_pool(
    get: &dyn Fn(&str) -> Option<String>,
    db_path: &std::path::Path,
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut explicit = false;
    if let Some(raw) = get("SENTINEL_PROXY_POOL") {
        explicit = true;
        for line in raw
            .split(['\n', '\r', ';'])
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            out.push(http::normalize_proxy_line(line)?);
        }
    }
    if let Some(path) = get("SENTINEL_PROXY_POOL_FILE")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    {
        explicit = true;
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("读取 SENTINEL_PROXY_POOL_FILE 失败: {path}"))?;
        for line in text
            .split(['\n', '\r'])
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            out.push(http::normalize_proxy_line(line)?);
        }
    }
    if !explicit && db_path.exists() {
        match store::Store::open(db_path) {
            Ok(db) => {
                db.init()?;
                for entry in db.list_proxies(true)? {
                    if let Ok(line) = http::normalize_proxy_line(&entry.line) {
                        out.push(line);
                    }
                }
                if !out.is_empty() {
                    info!(
                        "代理池：从数据库读取 {} 条启用代理（{}）",
                        out.len(),
                        db_path.display()
                    );
                }
            }
            Err(err) => warn!("读取数据库代理池失败: {err:#}"),
        }
    }
    Ok(out)
}

// ─────────────────────────── sentinel token 源 ───────────────────────────

/// sentinel 一次性的主 token + SO token。
#[derive(Debug, Clone, Default)]
pub struct SentinelToken {
    pub token: String,
    pub so_token: Option<String>,
}

/// 抽象 sentinel token 生成器，隔离尚未就绪的 `mint` 模块。
/// Sentinel token 来源。
///
/// 要求 `Send + Sync`：注册流程会被放进多线程 runtime 并发执行，token 源必须
/// 能跨线程共享，否则 future 不是 `Send`，`tokio::spawn` 用不了。
pub trait SentinelTokenSource: Send + Sync {
    fn token(&self, flow: &str, device_id: &str) -> Result<SentinelToken>;
}

/// 占位实现：`sentinel_rs::mint::mint_t` 由 mint 代理实现中。
///
/// 就绪后新增一个 impl 即可接上，注册链路本身不用改。
#[derive(Debug, Default, Clone, Copy)]
pub struct MissingSentinelSource;

impl SentinelTokenSource for MissingSentinelSource {
    fn token(&self, flow: &str, _device_id: &str) -> Result<SentinelToken> {
        bail!(
            "TODO(mint): sentinel token 生成器尚未就绪，无法为 flow={flow} 取 token \
             （等 sentinel_rs::mint::mint_t 落地后实现 SentinelTokenSource）"
        )
    }
}

// ─────────────────────────── 结果 / 编排 ───────────────────────────

/// 一次注册的结果（dry-run 时只有 `plan` 有内容）。
#[derive(Debug, Clone, Default)]
pub struct RegistrationOutcome {
    pub dry_run: bool,
    pub email: String,
    pub password: String,
    pub access_token: Option<String>,
    pub totp_secret: Option<String>,
    pub account_id: Option<i64>,
    /// dry-run 打印的请求计划（method + url + label）。
    pub plan: Vec<String>,
    /// 本次会话 HTTP 上行 / 下行字节（粗算，不含 TLS 开销）。
    pub traffic_sent: u64,
    pub traffic_recv: u64,
}

/// 一次注册里的随机身份（邮箱来自邮箱 API，密码/设备 id 本地生成）。
#[derive(Debug, Clone)]
pub struct RegisterIdentity {
    pub email: String,
    pub password: String,
    pub device_id: String,
}

impl RegisterIdentity {
    pub fn new(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            password: auth::random_password(16),
            device_id: uuid::Uuid::new_v4().to_string(),
        }
    }

    /// dry-run 用的占位身份：不碰邮箱 API。
    pub fn placeholder() -> Self {
        let tag: String = uuid::Uuid::new_v4()
            .simple()
            .to_string()
            .chars()
            .take(8)
            .collect();
        Self::new(format!("dryrun+{tag}@example.invalid"))
    }
}

/// 注册一次。dry-run 只产出请求计划，不联网。
///
/// 真实模式（`SENTINEL_LIVE_REGISTER=1`）用 [`sentinel::live_source`] 造真实 token 源；
/// dry-run 用 [`MissingSentinelSource`]——它一被调用就报错，而 dry-run 根本不会调它。
///
/// 进来第一件事是**定下本次的设备指纹**：UA / `accept-language` / client hints /
/// token profile / TLS emulation 全部由这一份派生，保证一个账号一套且完全自洽。
pub async fn register_once(cfg: &RegisterConfig) -> Result<RegistrationOutcome> {
    register_once_at(cfg, 0).await
}

/// 按账号序号注册（第 `index` 个邮箱 / 第 `index` 个代理，均从 0 起）。
pub async fn register_once_at(cfg: &RegisterConfig, index: usize) -> Result<RegistrationOutcome> {
    let cfg = cfg.clone().with_fingerprint();
    log_fingerprint(&cfg);
    if cfg.dry_run {
        return register_once_at_with(&cfg, &MissingSentinelSource, index).await;
    }
    let source = sentinel::live_source(
        &cfg.user_agent,
        &cfg.accept_language,
        cfg.proxy_for(index).as_deref(),
        cfg.fingerprint.as_ref(),
    )
    .context("初始化 sentinel token 源失败")?;
    register_once_at_with(&cfg, &source, index).await
}

/// 打一行本次实际使用的设备画像（`SENTINEL_LOG=info` 默认可见）。
fn log_fingerprint(cfg: &RegisterConfig) {
    match &cfg.fingerprint {
        Some(fp) => info!("[fp] {} ua={}", fp.summary(), fp.user_agent),
        None => info!("[fp] 固定指纹（显式 UA / 语言覆盖）: ua={}", cfg.user_agent),
    }
}

/// 可注入 sentinel token 源的版本（便于接 mint，也便于测试）。
pub async fn register_once_with(
    cfg: &RegisterConfig,
    sentinel: &dyn SentinelTokenSource,
) -> Result<RegistrationOutcome> {
    register_once_at_with(cfg, sentinel, 0).await
}

/// 可注入 token 源 + 指定账号序号的版本。
pub async fn register_once_at_with(
    cfg: &RegisterConfig,
    sentinel: &dyn SentinelTokenSource,
    index: usize,
) -> Result<RegistrationOutcome> {
    cfg.require_live_prerequisites()?;

    if cfg.dry_run {
        let identity = RegisterIdentity::placeholder();
        let steps = build_plan_steps_at(cfg, &identity, index);
        let http_count = steps.iter().filter(|step| step.is_http()).count();
        info!(
            "dry-run：仅构造请求，不会联网（共 {} 步，其中 {http_count} 个 HTTP 请求）",
            steps.len()
        );
        return Ok(RegistrationOutcome {
            dry_run: true,
            email: identity.email,
            password: identity.password,
            plan: steps.iter().map(|step| step.describe()).collect(),
            ..Default::default()
        });
    }

    live_register(cfg, sentinel, index).await
}

/// 只验证 authorize 会话是否建得起来：warmup → signin → authorize init。
///
/// **不领邮箱、不注册、不发码**，所以可以随便跑：signin 用保留域名
/// `preflight+<tag>@example.com` 当 `login_hint`（Python 侧同类探测里
/// `400 invalid_username` 被视为"会话正常，只是域名被拒"）。
/// 存在的意义：链路上任何一步坏掉都会在下游 `user/register` 变成
/// 409 invalid_state，而那时邮箱已经花掉了 —— 先在这里用 0 成本把状态摸清。
pub async fn preflight_authorize(cfg: &RegisterConfig) -> Result<Vec<String>> {
    let cfg = cfg.clone().with_fingerprint();
    log_fingerprint(&cfg);

    let http = http::Client::build_with_emulation(
        &cfg.user_agent,
        cfg.proxy.as_deref(),
        http::RetryPolicy::default(),
        cfg.emulation_profile(),
    )?;

    let probe = cfg.auth_builder("");
    let warm = authorize::warmup(&http, &probe).await?;

    let tag: String = uuid::Uuid::new_v4()
        .simple()
        .to_string()
        .chars()
        .take(8)
        .collect();
    let email = format!("preflight+{tag}@example.com");
    let builder = cfg.auth_builder(&warm.device_id);

    let auth_url = authorize::fetch_authorize_url(
        &http,
        &builder,
        &email,
        &warm.csrf_token,
        &warm.device_id,
    )
    .await?;
    let init = authorize::auth_oauth_init(&http, &builder, &auth_url, &warm.device_id).await?;

    let landing = init
        .landing_url
        .split('?')
        .next()
        .unwrap_or(&init.landing_url)
        .to_string();
    let verdict = auth::classify_landing(&init.landing_url, auth::Intent::Signup);
    let (traffic_sent, traffic_recv) = http.traffic();

    Ok(vec![
        format!("warmup          : ok（第 {} 次）oai-did={}…", warm.attempts, &warm.device_id[..warm.device_id.len().min(8)]),
        format!("authorize hops  : {}", init.hops.join(" → ")),
        format!("authorize 落地  : {landing}"),
        format!("判定            : {verdict:?}"),
        format!("最终状态码      : {}", init.final_status),
        format!(
            "流量            : 上行≈{:.0}KB 下行≈{:.0}KB 合计≈{:.0}KB",
            traffic_sent as f64 / 1024.0,
            traffic_recv as f64 / 1024.0,
            (traffic_sent + traffic_recv) as f64 / 1024.0
        ),
    ])
}

/// 真实链路（沙箱内不会执行；`SENTINEL_LIVE_REGISTER=1` 才会进入）。
async fn live_register(
    cfg: &RegisterConfig,
    sentinel: &dyn SentinelTokenSource,
    index: usize,
) -> Result<RegistrationOutcome> {
    use auth::Intent;

    cfg.require_live_prerequisites()?;

    let proxy = cfg.proxy_for(index);
    let http = http::Client::build_with_emulation(
        &cfg.user_agent,
        proxy.as_deref(),
        http::RetryPolicy::default(),
        cfg.emulation_profile(),
    )?;

    // 0) warmup：GET chatgpt.com/api/auth/csrf —— 种 oai-did。
    //    Python run_register 的第一件事，且必须在领邮箱之前拦掉：没有 oai-did 的会话
    //    在 signin 阶段拿不到 auth.openai.com 的 authorize URL，后续必 409，别为注定
    //    失败的轮次浪费一个邮箱。
    let probe = cfg.auth_builder("");
    let warm = authorize::warmup(&http, &probe).await?;

    // 1) 邮箱：固定邮箱列表里按序号取，否则走领邮箱 API
    let fixed = cfg.mailbox_for(index);
    let mailbox = match (fixed, &cfg.email_api) {
        (Some(fixed), _) => {
            info!(
                "[email] 固定邮箱: {}（跳过领邮箱 API）",
                fixed.email
            );
            email::Mailbox {
                email: fixed.email.clone(),
                code_url: fixed.code_url.clone(),
                expires_at: None,
            }
        }
        (None, Some(api)) => {
            let mail = email::MailApiClient::new(&http, api.clone());
            mail.create_mailbox(None, None)
                .await
                .context("创建邮箱失败")?
        }
        (None, None) => bail!(
            "缺少邮箱配置：{}（email----code_url）或 {}（领邮箱 API）",
            email::ENV_ENTRY,
            email::ENV_BASE_URL
        ),
    };
    let mut identity = RegisterIdentity::new(mailbox.email.clone());
    // oai-did 必须用 warmup 种下的那个（Python `_resolve_device_id`：cookie 优先，
    // 凭空 uuid4 服务端不认这个会话 —— 那正是 409 invalid_state 的上游根因）
    identity.device_id = warm.device_id.clone();
    let builder = cfg.auth_builder(&identity.device_id);

    // 2) signin → authorize URL。邮箱靠 login_hint 透传进去；
    //    Python 当前**不再 POST authorize/continue**（那个 POST 0 次调用）。
    let auth_url = authorize::fetch_authorize_url(
        &http,
        &builder,
        &identity.email,
        &warm.csrf_token,
        &identity.device_id,
    )
    .await?;

    // 3) authorize init：整套浏览器头 GET + 跟随重定向 → 建立后续步骤要用的 state
    let init = authorize::auth_oauth_init(&http, &builder, &auth_url, &identity.device_id).await?;
    info!(
        "[authorize] 状态码序列: {}",
        init.hops.join(" → ")
    );

    // 4) 判定新账号 / 已有账号：**只看 authorize 落地 URL**
    //    （Python `_classify_authorize_landing`；authorize/continue 的 page.type 已失效）
    let mut verdict = auth::classify_landing(&init.landing_url, Intent::Signup);
    if verdict == auth::Landing::Unknown {
        // 落地 URL 判不出时才回退到已废弃的 authorize/continue 探测（Python 同样兜底）
        warn!("[signup] authorize 落地 URL 无法判定，回退 authorize/continue 探测");
        let st = sentinel.token("authorize_continue", &identity.device_id)?;
        let spec = builder.authorize_continue(&identity.email, &st.token, "signup");
        let resp = http.execute(&spec).await?;
        if resp.status >= 400 {
            warn!(
                "authorize/continue 探测返回 {}: {}",
                resp.status,
                http::body_string(&resp).chars().take(300).collect::<String>()
            );
        } else {
            let landing = auth::parse_authorize_continue(&http::body_string(&resp))?;
            if let Some(page) = landing.page.as_ref() {
                info!("authorize/continue page.type = {}", page.kind);
            }
            verdict = auth::classify_landing(&landing.continue_url, Intent::Signup);
        }
    }
    match verdict {
        auth::Landing::New => info!(
            "[signup] 判定为新账号（落地 {}）",
            init.landing_url.split('?').next().unwrap_or("")
        ),
        auth::Landing::Existing => bail!(
            "authorize 落地判定为已有账号（{}），本轮不进入注册密码流程",
            init.landing_url.split('?').next().unwrap_or("")
        ),
        auth::Landing::Unknown => warn!("[signup] 仍判不出新/已有账号，保守按新注册继续"),
    }

    // 5) GET create-account/password —— 整页导航建立"设密码"页状态
    //    （真机是点「Continue with password」后的 navigatedWithinDocument，纯协议用
    //    一次文档 GET 等价；这次导航之后要铸新的 document-navigation-id）
    let page = builder.create_account_password_page();
    let resp = http.execute(&page).await?;
    info!(
        "[4/10] create-account/password 页面 status={}（Location: {}）",
        resp.status,
        resp.header("location").map(str::trim).unwrap_or("-")
    );
    builder.new_document_navigation();

    // 6) user/register 设密码 —— 服务端账号在这一步真正建立
    let st = sentinel.token(sentinel::FLOW_USERNAME_PASSWORD_CREATE, &identity.device_id)?;
    let spec = builder.register_password(&identity.email, &identity.password, &st);
    let resp = http.execute(&spec).await?;
    if resp.status != 200 {
        bail!(
            "user/register 失败: HTTP {} body={}（会话 state 没建立时这里必 409 invalid_state）",
            resp.status,
            http::body_string(&resp).chars().take(600).collect::<String>()
        );
    }
    info!("[5/10] 密码注册成功（账号已在服务端建立）");

    // ⚠️ 立刻落库：密码只活在内存里，后面发码/验证码/create_account 任何一步挂掉，
    //    这个号就永久进不去了（Python 在 POST 200 之后同样立刻回调落盘）。
    let store = store::Store::open(&cfg.db_path)?;
    store.init()?;
    let pending = store::Account {
        email: identity.email.clone(),
        password: identity.password.clone(),
        cookies: merge_cookie_headers(&[
            http.cookie_header_for(auth::AUTH_BASE),
            http.cookie_header_for(auth::CHATGPT_BASE),
        ]),
        status: "pending_otp".to_string(),
        created_at: store::now_ts(),
        updated_at: store::now_ts(),
        ..Default::default()
    };
    store.save_account(&pending)?;

    // 7) 发码（POST user/register 成功后服务端切到 email_otp_send 页，必须重新发码）
    builder.new_document_navigation();
    let st = sentinel.token(sentinel::FLOW_EMAIL_OTP, &identity.device_id)?;
    let spec = builder.send_otp(&st);
    let resp = http.execute(&spec).await?;
    if resp.status != 200 {
        bail!(
            "发送 OTP 失败: HTTP {} body={}",
            resp.status,
            http::body_string(&resp).chars().take(600).collect::<String>()
        );
    }
    info!("[6/10] OTP 已发送");

    // 6) 取码
    let code = email::poll_otp(
        &http,
        &mailbox.code_url,
        cfg.otp_max_wait_secs,
        cfg.otp_poll_interval_secs,
    )
    .await
    .context("等待邮箱验证码失败")?;
    info!("已取得邮箱验证码");

    // 8) 验证 OTP（该 flow 服务端要求 SO token）
    let st = sentinel.token(sentinel::FLOW_EMAIL_OTP_VALIDATE, &identity.device_id)?;
    let spec = builder.verify_otp(&code, &st);
    let resp = http.execute(&spec).await?;
    if resp.status != 200 {
        bail!(
            "email-otp/validate 失败: HTTP {} body={}",
            resp.status,
            http::body_string(&resp).chars().take(600).collect::<String>()
        );
    }
    info!("[7/10] OTP 验证成功");

    // 9) 创建账户（姓名/生日；该 flow 服务端要求 SO token）
    let st = sentinel.token(sentinel::FLOW_CREATE_ACCOUNT, &identity.device_id)?;
    let spec = builder.create_account(&st);
    let resp = http.execute(&spec).await?;
    if resp.status != 200 {
        bail!(
            "create_account 失败: HTTP {} body={}",
            resp.status,
            http::body_string(&resp).chars().take(600).collect::<String>()
        );
    }
    let created = auth::parse_create_account(&http::body_string(&resp))?;
    info!(
        "[8/10] create_account ok（continue_url={}）",
        if created.continue_url.is_empty() { "空" } else { "有" }
    );
    if created.continue_url.is_empty() {
        warn!("create_account 未返回 continue_url，改用 cookie 里的 workspace id 自行 select");
    }

    // 9) workspace select → 跟随重定向 → callback code → session → token 交换
    //    （对齐 auth_flow.create_account() 之后的 9/10 步；尽力而为，失败不丢号）
    let handoff = complete_oauth(&http, &builder, &created.continue_url).await;

    // 10) 可选 2FA：enroll → 用 TOTP 激活（现在有真 access_token 了）
    let mut totp_secret = None;
    if cfg.enable_2fa {
        if handoff.access_token.is_empty() {
            warn!("2FA：未拿到 access_token（oauth 交换失败），跳过 enroll/activate");
        } else {
            let access_token = handoff.access_token.as_str();
            let st = sentinel.token(sentinel::FLOW_CREATE_ACCOUNT, &identity.device_id)?;
            let spec = twofa::enroll_spec(&builder, access_token, &st);
            let resp = http.execute(&spec).await?;
            let enrolled = twofa::parse_enroll(&http::body_string(&resp))?;
            let code = twofa::totp_now(&enrolled.secret)?;
            let st = sentinel.token(sentinel::FLOW_CREATE_ACCOUNT, &identity.device_id)?;
            let spec = twofa::activate_spec(&builder, access_token, &code, &enrolled.session_id, &st);
            http.execute(&spec).await?;
            totp_secret = Some(enrolled.secret);
        }
    }

    // 10) 落库（access_token / cookies 都来自上一步；账号在 user/register 时已写过
    //     pending_otp，这里按 email upsert 更新成最终状态）
    //     已有行的套餐字段原样带回去，别被这次 upsert 抹掉。
    let base = store.get_account(&identity.email)?.unwrap_or_default();
    let account = store::Account {
        email: identity.email.clone(),
        password: identity.password.clone(),
        access_token: handoff.access_token.clone(),
        totp_secret: totp_secret.clone().unwrap_or_default(),
        cookies: merge_cookie_headers(&[
            http.cookie_header_for(auth::AUTH_BASE),
            http.cookie_header_for(auth::CHATGPT_BASE),
        ]),
        status: if handoff.access_token.is_empty() {
            "registered_no_token".to_string()
        } else {
            "registered".to_string()
        },
        plan_type: base.plan_type,
        plan_display: base.plan_display,
        is_trial: base.is_trial,
        trial_state: base.trial_state,
        eligible_new_user: base.eligible_new_user,
        has_discount: base.has_discount,
        discount_summary: base.discount_summary,
        discounts_json: base.discounts_json,
        plan_updated_at: base.plan_updated_at,
        created_at: base.created_at,
        updated_at: store::now_ts(),
    };
    let account_id = store.save_account(&account)?;

    let (traffic_sent, traffic_recv) = http.traffic();
    info!(
        "[traffic] 上行≈{:.0}KB 下行≈{:.0}KB 合计≈{:.0}KB",
        traffic_sent as f64 / 1024.0,
        traffic_recv as f64 / 1024.0,
        (traffic_sent + traffic_recv) as f64 / 1024.0
    );

    Ok(RegistrationOutcome {
        dry_run: false,
        email: identity.email,
        password: identity.password,
        access_token: Some(handoff.access_token).filter(|token| !token.is_empty()),
        totp_secret,
        account_id: Some(account_id),
        plan: Vec::new(),
        traffic_sent,
        traffic_recv,
    })
}

/// 合并多个 `Cookie:` 头字符串（去空、去重名）。
pub(crate) fn merge_cookie_headers(headers: &[String]) -> String {
    let mut seen: Vec<String> = Vec::new();
    let mut out: Vec<String> = Vec::new();
    for header in headers {
        for part in header.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let name = part.split_once('=').map(|(n, _)| n.trim()).unwrap_or(part);
            if seen.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                continue;
            }
            seen.push(name.to_string());
            out.push(part.to_string());
        }
    }
    out.join("; ")
}

// ─────────────────── create_account 之后（workspace / callback / oauth）───────────────────

/// `create_account` 之后的收尾：workspace/select → 跟随重定向拿 callback →
/// 消费 callback 种 session cookie → `chatgpt/api/auth/session` → `oauth/token`。
///
/// 全部**尽力而为**：任何一步失败只打 WARN，账号本身已经建好了，不能因为拿不到
/// access_token 就把号丢掉（Python 侧这里会抛，故意放宽）。
async fn complete_oauth(
    http: &http::Client,
    builder: &auth::AuthRequestBuilder,
    continue_url: &str,
) -> auth::OAuthHandoff {
    let mut out = auth::OAuthHandoff::default();
    let mut next = auth::absolute_url(continue_url, auth::AUTH_BASE);

    // 1) 没有 continue_url、或落地在 /workspace 页面 → 用 workspace id 主动 select
    if next.is_empty() || auth::is_workspace_page(&next) {
        let workspace_id = auth::workspace_id_from_url(&next).or_else(|| {
            auth::workspace_id_from_cookie_header(&http.cookie_header_for(auth::AUTH_BASE))
        });
        match workspace_id {
            Some(workspace_id) => {
                info!("workspace/select: workspace_id={workspace_id}");
                let spec = builder.select_workspace(&workspace_id);
                match http.execute(&spec).await {
                    Ok(resp) => match auth::parse_workspace_select(resp.status, &resp.body) {
                        Ok(parsed) if !parsed.continue_url.is_empty() => {
                            next = auth::absolute_url(&parsed.continue_url, auth::AUTH_BASE);
                            debug!("workspace/select → {next}");
                        }
                        Ok(_) => warn!("workspace/select 未返回 continue_url"),
                        Err(err) => warn!("workspace/select 解析失败: {err:#}"),
                    },
                    Err(err) => warn!("workspace/select 请求失败: {err:#}"),
                }
            }
            None => warn!(
                "没拿到 workspace id（continue_url 为空，且 cookie 里没有 oai-client-auth-session）"
            ),
        }
    }
    out.continue_url = next.clone();
    if next.is_empty() {
        warn!("OAuth 段跳过：没有可用的 continue_url");
        return out;
    }

    // 2) 逐跳跟随，直到捕获 NextAuth callback（带 code）
    match follow_redirect_chain(http, builder, &next).await {
        Ok((callback, final_url)) => {
            if callback.is_empty() {
                warn!("重定向链未捕获 callback code（final={final_url}）");
            } else {
                out.callback_url = callback.clone();
                out.code = auth::callback_code(&callback).unwrap_or_default();
                info!("捕获 callback（未消费）: code={}", !out.code.is_empty());
                // 3) 主动消费 callback：让 chatgpt.com 种 __Secure-next-auth.session-token
                let spec = builder.navigation_from(&callback, &format!("{}/", auth::AUTH_BASE));
                let _ = http.execute(&spec).await;
            }
        }
        Err(err) => warn!("跟随重定向链失败: {err:#}"),
    }

    // 4) chatgpt 会话（accessToken 的权威来源）
    let spec = builder.chat_session();
    match http.execute(&spec).await {
        Ok(resp) => match auth::parse_chat_session(&resp.body) {
            Ok(session) => {
                if !session.access_token.is_empty() {
                    out.access_token = session.access_token;
                }
                if !session.session_token.is_empty() {
                    out.session_token = session.session_token;
                }
                debug!(
                    "chatgpt session: at={} st={}",
                    !out.access_token.is_empty(),
                    !out.session_token.is_empty()
                );
            }
            Err(err) => warn!("chatgpt session 解析失败: {err:#}"),
        },
        Err(err) => warn!("chatgpt session 请求失败: {err:#}"),
    }
    if out.session_token.is_empty() {
        out.session_token = auth::cookie_value(
            &http.cookie_header_for(auth::CHATGPT_BASE),
            "__Secure-next-auth.session-token",
        )
        .unwrap_or_default();
    }

    // 5) code → access_token / refresh_token（尽力；与 session 互为兜底）
    //
    // ⚠️ 正常流程走到这里时，access_token 已经在第 4 步由 chatgpt session 拿到；
    // 此时再打 oauth/token 必然 401 invalid_client —— 我们这条链路没有 PKCE
    // code_verifier，且该 code 已被 NextAuth 消费。这种情况直接跳过，不再刷 WARN。
    if !out.access_token.is_empty() {
        debug!("已有 session access_token，跳过 oauth/token 交换（预期行为）");
    } else if out.code.is_empty() {
        warn!("既没有 callback code 也没有 session AT，无法获取 access_token");
    } else {
        let params = auth::OAuthParams::default();
        let spec = auth::exchange_code_for_token(&out.code, &params);
        match http.execute(&spec).await {
            Ok(resp) => match auth::parse_token_exchange(resp.status, &resp.body) {
                Ok(token) => {
                    if out.access_token.is_empty() {
                        out.access_token = token.access_token;
                    }
                    out.refresh_token = token.refresh_token;
                    info!(
                        "oauth/token ok: at={} rt={}",
                        !out.access_token.is_empty(),
                        !out.refresh_token.is_empty()
                    );
                }
                Err(err) => warn!("oauth/token 交换失败: {err:#}"),
            },
            Err(err) => warn!("oauth/token 请求失败: {err:#}"),
        }
    }
    out
}

/// 逐跳 GET 跟随 3xx，返回 `(callback_url, final_url)`。
///
/// 对齐 Python `follow_redirect_chain()` 的关键约定：**不主动 GET callback**，
/// 只记录它（`code` 被消费前留给后面的交换）。`/workspace` 页面（200）会主动
/// 调 `workspace/select` 换下一跳。
async fn follow_redirect_chain(
    http: &http::Client,
    builder: &auth::AuthRequestBuilder,
    start: &str,
) -> Result<(String, String)> {

    // 逐跳 GET 跟随 3xx，返回 `(callback_url, final_url)`。
    const MAX_HOPS: usize = 12;
    let mut current = start.to_string();
    let mut referer = format!("{}/", auth::AUTH_BASE);

    for hop in 1..=MAX_HOPS {
        if auth::is_callback_url(&current) && auth::callback_code(&current).is_some() {
            return Ok((current.clone(), current));
        }
        let spec = builder.navigation_from(&current, &referer);
        let resp = http
            .execute(&spec)
            .await
            .with_context(|| format!("第 {hop} 跳请求失败: {current}"))?;
        let status = resp.status;

        if (300..400).contains(&status) {
            let location = resp.header("location").map(str::trim).unwrap_or("");
            if location.is_empty() {
                debug!("第 {hop} 跳 {status} 但没有 Location，结束");
                break;
            }
            let next = auth::absolute_url(location, &current);
            referer = current.clone();
            if auth::is_callback_url(&next) && auth::callback_code(&next).is_some() {
                return Ok((next.clone(), next));
            }
            debug!("第 {hop} 跳 {status} → {next}");
            current = next;
            continue;
        }

        if status == 200 && auth::is_workspace_page(&current) {
            let workspace_id =
                auth::workspace_id_from_cookie_header(&http.cookie_header_for(auth::AUTH_BASE))
                    .or_else(|| auth::workspace_id_from_html(&resp.body));
            if let Some(workspace_id) = workspace_id {
                let spec = builder.select_workspace(&workspace_id);
                if let Ok(selected) = http.execute(&spec).await {
                    if let Ok(parsed) =
                        auth::parse_workspace_select(selected.status, &selected.body)
                    {
                        if !parsed.continue_url.is_empty() {
                            referer = current.clone();
                            current = auth::absolute_url(&parsed.continue_url, &current);
                            info!("workspace 页面 → workspace/select → {current}");
                            continue;
                        }
                    }
                }
            }
        }

        debug!("第 {hop} 跳 status={status}，终止");
        break;
    }
    Ok((String::new(), current))
}

// ─────────────────────────── dry-run 计划 ───────────────────────────

/// dry-run 计划里的一步：要么是 HTTP 请求，要么是**本地计算**（PoW / dx VM / 落库）。
///
/// 之所以要区分：sentinel 链里真正的"重活"（requirements 的 PoW、`mint_t` 的 VM）
/// 不发请求，但它们是计划里最关键的步骤——只打印 HTTP 会让人以为少了 sentinel。
#[derive(Debug, Clone)]
pub enum PlanStep {
    /// 一个待发送的 HTTP 请求。
    Http(http::RequestSpec),
    /// 本地计算 / 本地动作（不联网）。
    Local {
        label: &'static str,
        detail: String,
    },
}

impl PlanStep {
    pub fn local(label: &'static str, detail: impl Into<String>) -> Self {
        PlanStep::Local {
            label,
            detail: detail.into(),
        }
    }

    pub fn is_http(&self) -> bool {
        matches!(self, PlanStep::Http(_))
    }

    pub fn label(&self) -> &'static str {
        match self {
            PlanStep::Http(spec) => spec.label,
            PlanStep::Local { label, .. } => label,
        }
    }

    /// 一行可读描述（`register -n 1` 打印用）。
    pub fn describe(&self) -> String {
        match self {
            PlanStep::Http(spec) => spec.describe(),
            PlanStep::Local { label, detail } => format!("[本地] {label}: {detail}"),
        }
    }

    /// 带头的详细描述（HTTP 步骤会打印脱敏后的头 + body）。
    pub fn describe_with_headers(&self) -> String {
        match self {
            PlanStep::Http(spec) => spec.describe_with_headers(),
            PlanStep::Local { .. } => self.describe(),
        }
    }

    pub fn as_http(&self) -> Option<&http::RequestSpec> {
        match self {
            PlanStep::Http(spec) => Some(spec),
            PlanStep::Local { .. } => None,
        }
    }
}

/// 一个 sentinel 生成块：requirements（本地）→ `/sentinel/req`（HTTP）→ t/so（本地）。
///
/// `sentinel.req` 的 `p` 在 dry-run 里是占位符（真值要跑 PoW，且属于一次性凭证）。
fn sentinel_steps(flow: &str, device_id: &str, accept_language: &str) -> Vec<PlanStep> {
    vec![
        PlanStep::local(
            "sentinel.requirements",
            format!(
                "requirements_token(profile, sid) → gAAAAAC…~S（PoW difficulty=0，flow={flow}，\
                 id={device_id}；随后 POST 体 = {{\"p\":<该 token>,\"id\":<id>,\"flow\":\"{flow}\"}}）"
            ),
        ),
        PlanStep::Http(sentinel::ChallengeRequest::new("<requirements-token>", device_id, flow).spec(
            accept_language,
        )),
        PlanStep::local(
            "sentinel.turnstile",
            format!(
                "mint_t(turnstile.dx, p=requirements token) → t；若 challenge.so.required 再 \
                 mint_so(collector_dx, snapshot_dx) → so（so 依赖 TODO，flow={flow}）"
            ),
        ),
    ]
}

/// 用邮箱+密码重新登录，让会话变成"最近认证"（MFA enroll 的硬门槛）。
///
/// 复用注册链路的 authorize 半程：warmup → signin → authorize 落地 →
/// `password/verify` → 收尾（callback → chatgpt session）拿新的 access_token。
pub async fn relogin(
    cfg: &RegisterConfig,
    sentinel: &dyn SentinelTokenSource,
    http: &http::Client,
    email: &str,
    password: &str,
) -> Result<auth::OAuthHandoff> {
    let probe = cfg.auth_builder("");
    let warm = authorize::warmup(http, &probe).await?;
    let builder = cfg.auth_builder(&warm.device_id);

    let auth_url = authorize::fetch_authorize_url(
        http,
        &builder,
        email,
        &warm.csrf_token,
        &warm.device_id,
    )
    .await?;
    let init = authorize::auth_oauth_init(http, &builder, &auth_url, &warm.device_id).await?;
    info!("[login] authorize 落地: {}", init.landing_url);

    // 密码页导航（建立页面状态；password/verify 409 时也有兜底作用）
    if let Err(err) = http.execute(&builder.login_password_page()).await {
        warn!("[login] 打开密码页失败（继续尝试 password/verify）: {err:#}");
    }

    let st = sentinel.token("authorize_continue", &warm.device_id)?;
    let resp = http.execute(&builder.login_password_verify(password, &st)).await?;
    let body = http::body_string(&resp);
    if !resp.is_success() {
        bail!(
            "password/verify 失败: HTTP {} {}",
            resp.status,
            body.chars().take(300).collect::<String>()
        );
    }

    let continue_url = continue_url_from_json(body);
    debug!("[login] continue_url={continue_url}");
    Ok(complete_oauth(http, &builder, &continue_url).await)
}

/// 从 password/verify 的 JSON 里找后续跳转地址（服务端字段名不固定）。
fn continue_url_from_json(body: &str) -> String {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return String::new();
    };
    for key in ["continue_url", "continueUrl", "url", "redirect_url"] {
        if let Some(url) = value.get(key).and_then(|v| v.as_str()) {
            if !url.trim().is_empty() {
                return url.trim().to_string();
            }
        }
    }
    if let Some(url) = value
        .get("data")
        .and_then(|data| data.get("continue_url"))
        .and_then(|v| v.as_str())
    {
        return url.trim().to_string();
    }
    String::new()
}

/// 一次 enroll 尝试的结果。
enum MfaAttempt {
    Enrolled(String),
    /// 401 `recent_auth_required`：必须先重新认证。
    Reauth,
    Failed(String),
}

/// enroll → 本地算 TOTP → activate。
async fn try_enroll(
    http: &http::Client,
    builder: &auth::AuthRequestBuilder,
    access_token: &str,
) -> Result<MfaAttempt> {
    let st = SentinelToken {
        token: String::new(),
        so_token: None,
    };
    let resp = http
        .execute(&twofa::enroll_spec(builder, access_token, &st))
        .await?;
    let body = http::body_string(&resp).to_string();
    if resp.status == 401 && body.contains("recent_auth_required") {
        return Ok(MfaAttempt::Reauth);
    }
    if !resp.is_success() {
        return Ok(MfaAttempt::Failed(format!(
            "mfa/enroll HTTP {} {}",
            resp.status,
            body.chars().take(160).collect::<String>()
        )));
    }
    let enrolled = twofa::parse_enroll(&body)?;
    let code = twofa::totp_now(&enrolled.secret)?;
    let resp = http
        .execute(&twofa::activate_spec(
            builder,
            access_token,
            &code,
            &enrolled.session_id,
            &st,
        ))
        .await?;
    if !resp.is_success() {
        return Ok(MfaAttempt::Failed(format!(
            "activate HTTP {} {}",
            resp.status,
            http::body_string(&resp).chars().take(160).collect::<String>()
        )));
    }
    Ok(MfaAttempt::Enrolled(enrolled.secret))
}

/// 补绑 2FA 的单账号结果。
#[derive(Debug, Clone)]
pub struct TwoFaOutcome {
    pub email: String,
    pub status: String,
    pub secret: Option<String>,
}

/// 给库里已注册的账号补绑 TOTP（只依赖 `access_token`，不需要密码/邮箱）。
///
/// 流程对齐 [`live_register`] 里的 2FA 分支：`mfa_info` → 已绑就跳过 →
/// `mfa/enroll` → 用 secret 现算 TOTP → `mfa/user/activate_enrollment` → 落库。
pub async fn enable_2fa(
    cfg: &RegisterConfig,
    only: Option<&str>,
) -> Result<Vec<TwoFaOutcome>> {
    let store = store::Store::open(&cfg.db_path)?;
    store.init()?;
    let accounts = store.list_accounts(10_000)?;

    let mut outcomes = Vec::new();
    for (index, account) in accounts.iter().enumerate() {
        if let Some(want) = only {
            if !account.email.eq_ignore_ascii_case(want.trim()) {
                continue;
            }
        }
        if account.access_token.trim().is_empty() {
            outcomes.push(TwoFaOutcome {
                email: account.email.clone(),
                status: "跳过：没有 access_token".to_string(),
                secret: None,
            });
            continue;
        }
        if !account.totp_secret.trim().is_empty() {
            outcomes.push(TwoFaOutcome {
                email: account.email.clone(),
                status: "跳过：本地已记录 TOTP".to_string(),
                secret: Some(account.totp_secret.clone()),
            });
            continue;
        }

        let proxy = cfg.proxy_for(index);
        let http = http::Client::build_with_emulation(
            &cfg.user_agent,
            proxy.as_deref(),
            http::RetryPolicy::default(),
            cfg.emulation_profile(),
        )?;
        let builder = cfg.auth_builder("");
        let st = SentinelToken {
            token: String::new(),
            so_token: None,
        };
        let access_token = account.access_token.trim();

        // 1) 已绑就跳过（secret 取不回来，重复 enroll 也只会报错）
        let resp = match http
            .execute(&twofa::mfa_info_spec(&builder, access_token, &st))
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                outcomes.push(TwoFaOutcome {
                    email: account.email.clone(),
                    status: format!("失败：mfa_info 请求失败: {err:#}"),
                    secret: None,
                });
                continue;
            }
        };
        if !resp.is_success() {
            outcomes.push(TwoFaOutcome {
                email: account.email.clone(),
                status: format!(
                    "失败：mfa_info HTTP {} {}",
                    resp.status,
                    http::body_string(&resp).chars().take(160).collect::<String>()
                ),
                secret: None,
            });
            continue;
        }
        let info = match twofa::parse_mfa_info(http::body_string(&resp)) {
            Ok(info) => info,
            Err(err) => {
                outcomes.push(TwoFaOutcome {
                    email: account.email.clone(),
                    status: format!("失败：mfa_info 响应解析失败: {err:#}"),
                    secret: None,
                });
                continue;
            }
        };
        if twofa::already_enrolled(&info) {
            outcomes.push(TwoFaOutcome {
                email: account.email.clone(),
                status: "跳过：服务端已启用 TOTP".to_string(),
                secret: None,
            });
            continue;
        }

        // 2) enroll：401 recent_auth_required 时先用密码重新登录再重试
        let mut access_token = account.access_token.trim().to_string();
        let mut attempt = match try_enroll(&http, &builder, &access_token).await {
            Ok(attempt) => attempt,
            Err(err) => {
                outcomes.push(TwoFaOutcome {
                    email: account.email.clone(),
                    status: format!("失败：enroll 请求失败: {err:#}"),
                    secret: None,
                });
                continue;
            }
        };
        if matches!(attempt, MfaAttempt::Reauth) {
            info!("[2fa] {} 需要最近认证，用密码重新登录…", account.email);
            if account.password.trim().is_empty() {
                outcomes.push(TwoFaOutcome {
                    email: account.email.clone(),
                    status: "失败：库里没有密码，无法重新认证".to_string(),
                    secret: None,
                });
                continue;
            }
            let source = sentinel::live_source(
                &cfg.user_agent,
                &cfg.accept_language,
                proxy.as_deref(),
                cfg.fingerprint.as_ref(),
            )
            .context("初始化 sentinel token 源失败")?;
            let handoff = match relogin(cfg, &source, &http, &account.email, account.password.trim()).await {
                Ok(handoff) => handoff,
                Err(err) => {
                    outcomes.push(TwoFaOutcome {
                        email: account.email.clone(),
                        status: format!("失败：重新登录失败: {err:#}"),
                        secret: None,
                    });
                    continue;
                }
            };
            if handoff.access_token.trim().is_empty() {
                outcomes.push(TwoFaOutcome {
                    email: account.email.clone(),
                    status: format!(
                        "失败：重新登录成功但没拿到 access_token（continue={}）",
                        handoff.continue_url
                    ),
                    secret: None,
                });
                continue;
            }
            access_token = handoff.access_token.clone();
            // 新会话的 cookie 也一起换掉，后面 activate 还用得上
            let cookies = merge_cookie_headers(&[
                http.cookie_header_for(auth::AUTH_BASE),
                http.cookie_header_for(auth::CHATGPT_BASE),
            ]);
            let mut refreshed = account.clone();
            refreshed.access_token = access_token.clone();
            if !cookies.is_empty() {
                refreshed.cookies = cookies;
            }
            refreshed.updated_at = store::now_ts();
            store.save_account(&refreshed)?;
            attempt = match try_enroll(&http, &builder, &access_token).await {
                Ok(attempt) => attempt,
                Err(err) => {
                    outcomes.push(TwoFaOutcome {
                        email: account.email.clone(),
                        status: format!("失败：重新登录后 enroll 失败: {err:#}"),
                        secret: None,
                    });
                    continue;
                }
            };
        }

        let secret = match attempt {
            MfaAttempt::Enrolled(secret) => secret,
            MfaAttempt::Reauth => {
                outcomes.push(TwoFaOutcome {
                    email: account.email.clone(),
                    status: "失败：重新登录后仍然要求再次认证".to_string(),
                    secret: None,
                });
                continue;
            }
            MfaAttempt::Failed(message) => {
                outcomes.push(TwoFaOutcome {
                    email: account.email.clone(),
                    status: format!("失败：{message}"),
                    secret: None,
                });
                continue;
            }
        };

        // 3) 落库（save_account 按 email upsert）
        let mut updated = account.clone();
        updated.access_token = access_token;
        updated.totp_secret = secret.clone();
        updated.updated_at = store::now_ts();
        store.save_account(&updated)?;
        outcomes.push(TwoFaOutcome {
            email: account.email.clone(),
            status: "已启用 TOTP".to_string(),
            secret: Some(secret),
        });
    }

    Ok(outcomes)
}

/// 未完成账号的修复结果。
#[derive(Debug, Clone)]
pub struct RepairOutcome {
    pub email: String,
    pub status: String,
    pub secret: Option<String>,
}

/// 从未完成账号继续：先尝试密码 relogin；pending_otp 再走一次 OTP 续跑。
///
/// 这条链路只用于库内 `pending_otp` / `registered_no_token` 的补账，
/// 正常注册仍然走 [`live_register`]。
pub async fn repair_incomplete_account(cfg: &RegisterConfig, email: &str) -> Result<RepairOutcome> {
    let db = store::Store::open(&cfg.db_path)?;
    db.init()?;
    let account = db
        .get_account(email)?
        .with_context(|| format!("库里没有账号: {email}"))?;
    if account.password.trim().is_empty() {
        bail!("账号没有密码，无法 relogin: {email}");
    }
    if account.status == "registered" && !account.totp_secret.trim().is_empty() {
        return Ok(RepairOutcome {
            email: account.email,
            status: "跳过：已注册且已有 TOTP".to_string(),
            secret: Some(account.totp_secret),
        });
    }

    let mailbox = cfg
        .mail_entries
        .iter()
        .find(|item| item.email.eq_ignore_ascii_case(email));
    let proxy = cfg.proxy_for(0);
    let http = http::Client::build_with_emulation(
        &cfg.user_agent,
        proxy.as_deref(),
        http::RetryPolicy::default(),
        cfg.emulation_profile(),
    )?;
    let source = sentinel::live_source(
        &cfg.user_agent,
        &cfg.accept_language,
        proxy.as_deref(),
        cfg.fingerprint.as_ref(),
    )
    .context("初始化 sentinel token 源失败")?;
    let device_id = account
        .cookies
        .as_str()
        .split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find(|(name, _)| name.trim() == "oai-did")
        .map(|(_, value)| value.trim().to_string())
        .unwrap_or_default();

    let handoff = if account.status == "pending_otp" {
        let mailbox = mailbox.with_context(|| {
            format!("没有找到 {email} 的取码地址（需要 REG_MAIL_ENTRY_FILE）")
        })?;
        let mut cookie_handoff = None;
        if !account.cookies.trim().is_empty() {
            let cookie_http = http::Client::build_with_emulation(
                &cfg.user_agent,
                proxy.as_deref(),
                http::RetryPolicy::default(),
                cfg.emulation_profile(),
            )?;
            cookie_http.seed_cookie_header(&account.cookies);
            let cookie_did = current_device_id(&cookie_http);
            info!("[repair] 先用落库 cookie 续跑 pending_otp（did={cookie_did}）");
            match resume_pending_with_cookies(
                cfg,
                &source,
                &cookie_http,
                &account.email,
                &mailbox.code_url,
                &cookie_did,
            )
            .await
            {
                Ok(handoff) if handoff.has_access_token() => cookie_handoff = Some(handoff),
                Ok(handoff) => warn!(
                    "[repair] cookie 续跑没有 token（continue_url={}）",
                    handoff.continue_url
                ),
                Err(err) => warn!("[repair] cookie 续跑失败: {err:#}"),
            }
        }
        if let Some(handoff) = cookie_handoff {
            handoff
        } else {
            resume_pending_otp(
                cfg,
                &source,
                &http,
                &account.email,
                account.password.trim(),
                Some(&mailbox.code_url),
            )
            .await?
        }
    } else {
        match relogin(cfg, &source, &http, &account.email, account.password.trim()).await {
            Ok(handoff) if handoff.has_access_token() => handoff,
            Ok(handoff) if is_create_page(&handoff.continue_url) => {
                info!(
                    "[repair] relogin 落到创建账号页（{}），继续 create_account",
                    handoff.continue_url
                );
                finish_create_account(cfg, &source, &http, &current_device_id(&http)).await?
            }
            Ok(handoff) => {
                if let Some(mailbox) = mailbox {
                    info!("[repair] relogin 没拿到 token，尝试 OTP 续跑");
                    resume_pending_otp(
                        cfg,
                        &source,
                        &http,
                        &account.email,
                        account.password.trim(),
                        Some(&mailbox.code_url),
                    )
                    .await?
                } else {
                    handoff
                }
            }
            Err(err) => {
                if let Some(mailbox) = mailbox {
                    info!("[repair] relogin 失败（{err:#}），尝试 OTP 续跑");
                    resume_pending_otp(
                        cfg,
                        &source,
                        &http,
                        &account.email,
                        account.password.trim(),
                        Some(&mailbox.code_url),
                    )
                    .await?
                } else {
                    return Err(err);
                }
            }
        }
    };

    if handoff.access_token.trim().is_empty() {
        bail!(
            "修复后没有 access_token（continue_url={}）: {}",
            handoff.continue_url,
            account.email
        );
    }

    // OAuth 已经拿到 token，先落库；后面 2FA 网络失败也不能把已完成的注册丢掉。
    let cookies = merge_cookie_headers(&[
        http.cookie_header_for(auth::AUTH_BASE),
        http.cookie_header_for(auth::CHATGPT_BASE),
    ]);
    let mut updated = account.clone();
    updated.access_token = handoff.access_token.clone();
    if !cookies.is_empty() {
        updated.cookies = cookies;
    }
    updated.status = "registered".to_string();
    updated.updated_at = store::now_ts();
    db.save_account(&updated)?;

    let builder = cfg.auth_builder(&device_id);
    let secret = match try_enroll(&http, &builder, &handoff.access_token).await? {
        MfaAttempt::Enrolled(secret) => secret,
        MfaAttempt::Reauth => {
            info!("[repair] 2FA enroll 要求最近认证，重新密码登录");
            let refreshed = relogin(
                cfg,
                &source,
                &http,
                &account.email,
                account.password.trim(),
            )
            .await?;
            if refreshed.access_token.trim().is_empty() {
                bail!("2FA 重认证后没有 access_token: {}", account.email);
            }
            updated.access_token = refreshed.access_token.clone();
            updated.updated_at = store::now_ts();
            db.save_account(&updated)?;
            match try_enroll(&http, &builder, &refreshed.access_token).await? {
                MfaAttempt::Enrolled(secret) => secret,
                MfaAttempt::Reauth => bail!("2FA 重认证后仍要求 recent_auth: {}", account.email),
                MfaAttempt::Failed(message) => bail!("2FA enroll 失败: {message}"),
            }
        }
        MfaAttempt::Failed(message) => bail!("2FA enroll 失败: {message}"),
    };
    if secret.trim().is_empty() {
        bail!("2FA enroll 返回空 secret: {}", account.email);
    }

    updated.totp_secret = secret.clone();
    updated.updated_at = store::now_ts();
    db.save_account(&updated)?;

    Ok(RepairOutcome {
        email: updated.email,
        status: "已补绑 TOTP".to_string(),
        secret: Some(secret),
    })
}

/// 用落库 cookie 直接续跑 pending_otp 的 OTP，不再重新 signin。
async fn resume_pending_with_cookies(
    cfg: &RegisterConfig,
    sentinel: &dyn SentinelTokenSource,
    http: &http::Client,
    email: &str,
    code_url: &str,
    device_id: &str,
) -> Result<auth::OAuthHandoff> {
    let builder = cfg.auth_builder(device_id);
    let st = sentinel.token(sentinel::FLOW_EMAIL_OTP, device_id)?;
    let mut resp = http.execute(&builder.send_otp(&st)).await?;
    if !resp.is_success() {
        warn!("[repair] cookie send_otp HTTP {}，尝试 resend_otp", resp.status);
        let st = sentinel.token(sentinel::FLOW_EMAIL_OTP, device_id)?;
        resp = http.execute(&builder.resend_otp(&st)).await?;
    }
    if !resp.is_success() {
        bail!(
            "cookie 发送 OTP 失败: HTTP {} {}",
            resp.status,
            http::body_string(&resp).chars().take(300).collect::<String>()
        );
    }
    info!("[repair] cookie OTP 已发送: {email}");
    let code = email::poll_otp(
        http,
        code_url,
        cfg.otp_max_wait_secs,
        cfg.otp_poll_interval_secs,
    )
    .await
    .context("等待邮箱验证码失败")?;
    let st = sentinel.token(sentinel::FLOW_EMAIL_OTP_VALIDATE, device_id)?;
    let resp = http.execute(&builder.verify_otp(&code, &st)).await?;
    if !resp.is_success() {
        bail!(
            "cookie email-otp/validate 失败: HTTP {} {}",
            resp.status,
            http::body_string(&resp).chars().take(300).collect::<String>()
        );
    }
    info!("[repair] cookie OTP 验证成功: {email}");
    let st = sentinel.token(sentinel::FLOW_CREATE_ACCOUNT, device_id)?;
    let resp = http.execute(&builder.create_account(&st)).await?;
    let body = http::body_string(&resp);
    if !resp.is_success() {
        // 有些 pending 账号服务端已经过了 create_account；用现有会话直接收尾。
        let handoff = complete_oauth(http, &builder, "").await;
        if handoff.has_access_token() {
            return Ok(handoff);
        }
        bail!(
            "cookie create_account 失败: HTTP {} {}",
            resp.status,
            body.chars().take(300).collect::<String>()
        );
    }
    let created = auth::parse_create_account(&body)?;
    Ok(complete_oauth(http, &builder, &created.continue_url).await)
}

/// 从 pending_otp 继续：密码登录 → OTP → create_account → OAuth handoff。
async fn resume_pending_otp(
    cfg: &RegisterConfig,
    sentinel: &dyn SentinelTokenSource,
    http: &http::Client,
    email: &str,
    password: &str,
    code_url: Option<&str>,
) -> Result<auth::OAuthHandoff> {
    let probe = cfg.auth_builder("");
    let warm = authorize::warmup(http, &probe).await?;
    let builder = cfg.auth_builder(&warm.device_id);
    let auth_url = authorize::fetch_authorize_url(
        http,
        &builder,
        email,
        &warm.csrf_token,
        &warm.device_id,
    )
    .await?;
    let init = authorize::auth_oauth_init(http, &builder, &auth_url, &warm.device_id).await?;
    info!("[repair] authorize 落地: {}", init.landing_url);

    if let Err(err) = http.execute(&builder.login_password_page()).await {
        warn!("[repair] 打开密码页失败（继续尝试 password/verify）: {err:#}");
    }
    let st = sentinel.token(sentinel::FLOW_AUTHORIZE_CONTINUE, &warm.device_id)?;
    let resp = http
        .execute(&builder.login_password_verify(password, &st))
        .await?;
    let body = http::body_string(&resp);
    if !resp.is_success() {
        if resp.status == 400 && body.contains("invalid_auth_step") {
            info!("[repair] password/verify 不接受当前步骤，改走 OTP-first");
        } else {
            bail!(
                "password/verify 失败: HTTP {} {}",
                resp.status,
                body.chars().take(300).collect::<String>()
            );
        }
    } else {
        let continue_url = continue_url_from_json(&body);
        debug!("[repair] password/verify continue_url={continue_url}");
        if is_create_page(&continue_url) {
            info!(
                "[repair] password/verify 落到创建账号页（{continue_url}），跳过 OTP"
            );
            return finish_create_account(cfg, sentinel, http, &warm.device_id).await;
        }
    }

    // pending 账号还停在 email-otp_send 页；先发码。
    let code_url = code_url.context("没有取码地址，且登录页不是创建账号页")?;
    builder.new_document_navigation();
    let st = sentinel.token(sentinel::FLOW_EMAIL_OTP, &warm.device_id)?;
    let mut resp = http.execute(&builder.send_otp(&st)).await?;
    if !resp.is_success() {
        // 已有账号的登录页用 resend；两条路径都是同一个邮箱验证码。
        warn!("[repair] send_otp HTTP {}，尝试 resend_otp", resp.status);
        let st = sentinel.token(sentinel::FLOW_EMAIL_OTP, &warm.device_id)?;
        resp = http.execute(&builder.resend_otp(&st)).await?;
    }
    if !resp.is_success() {
        let status = resp.status;
        let body = http::body_string(&resp).chars().take(600).collect::<String>();
        if status == 409 || status == 400 {
            info!(
                "[repair] OTP 发送被拒（HTTP {status}），当前流程可能已进入创建账号页，尝试 create_account"
            );
            return finish_create_account(cfg, sentinel, http, &warm.device_id).await;
        }
        bail!("发送 OTP 失败: HTTP {status} {body}");
    }
    info!("[repair] OTP 已发送");

    let code = email::poll_otp(
        http,
        code_url,
        cfg.otp_max_wait_secs,
        cfg.otp_poll_interval_secs,
    )
    .await
    .context("等待邮箱验证码失败")?;
    info!("[repair] 已取得邮箱验证码");

    let st = sentinel.token(sentinel::FLOW_EMAIL_OTP_VALIDATE, &warm.device_id)?;
    let resp = http.execute(&builder.verify_otp(&code, &st)).await?;
    if !resp.is_success() {
        bail!(
            "email-otp/validate 失败: HTTP {} {}",
            resp.status,
            http::body_string(&resp).chars().take(600).collect::<String>()
        );
    }
    info!("[repair] OTP 验证成功");

    finish_create_account(cfg, sentinel, http, &warm.device_id).await
}

/// 当前会话已经落在 about-you/create-account 页时，直接创建账号并收尾 OAuth。
async fn finish_create_account(
    cfg: &RegisterConfig,
    sentinel: &dyn SentinelTokenSource,
    http: &http::Client,
    device_id: &str,
) -> Result<auth::OAuthHandoff> {
    let builder = cfg.auth_builder(device_id);
    let st = sentinel.token(sentinel::FLOW_CREATE_ACCOUNT, device_id)?;
    let resp = http.execute(&builder.create_account(&st)).await?;
    let create_body = http::body_string(&resp);
    if !resp.is_success() {
        bail!(
            "create_account 失败: HTTP {} {}",
            resp.status,
            create_body.chars().take(600).collect::<String>()
        );
    }
    let created = auth::parse_create_account(&create_body)?;
    info!(
        "[repair] create_account ok（continue_url={}）",
        if created.continue_url.is_empty() { "空" } else { "有" }
    );
    Ok(complete_oauth(http, &builder, &created.continue_url).await)
}

fn is_create_page(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("/about-you") || lower.contains("/create-account")
}

fn current_device_id(http: &http::Client) -> String {
    auth::cookie_value(&http.cookie_header_for(auth::AUTH_BASE), "oai-did")
        .or_else(|| auth::cookie_value(&http.cookie_header_for(auth::CHATGPT_BASE), "oai-did"))
        .unwrap_or_default()
}

/// 构造 dry-run 的**完整**计划（含 sentinel 本地步骤，纯函数，不发请求）。
pub fn build_plan_steps(cfg: &RegisterConfig, identity: &RegisterIdentity) -> Vec<PlanStep> {
    build_plan_steps_at(cfg, identity, 0)
}

/// 同上，按账号序号取对应的固定邮箱。
pub fn build_plan_steps_at(
    cfg: &RegisterConfig,
    identity: &RegisterIdentity,
    index: usize,
) -> Vec<PlanStep> {
    // 指纹若已在配置里（register_once / main 预先生成），计划里的头就跟着指纹走。
    let builder = cfg.auth_builder(&identity.device_id);
    let st = SentinelToken {
        token: "<sentinel-token>".to_string(),
        so_token: Some("<sentinel-so-token>".to_string()),
    };
    let did = identity.device_id.as_str();
    let lang = cfg.accept_language.as_str();

    let mut steps: Vec<PlanStep> = Vec::new();

    // 邮箱：固定邮箱 / 领邮箱 API / 未配置占位，三种都写清楚。
    match (cfg.mailbox_for(index), &cfg.email_api) {
        (Some(fixed), _) => {
            steps.push(PlanStep::local(
                "email.fixed_mailbox",
                format!(
                    "固定邮箱 {}（跳过领邮箱 API，不消耗新地址）",
                    fixed.email
                ),
            ));
            steps.push(PlanStep::Http(email::inbox_spec(&email::redact_url(
                &fixed.code_url,
            ))));
        }
        (None, Some(api)) => {
            let mail = email::MailApiClient::new_offline(api.clone());
            steps.push(PlanStep::Http(mail.health_spec()));
            steps.push(PlanStep::Http(mail.create_mailbox_spec(None, None)));
            steps.push(PlanStep::Http(
                mail.inbox_spec("<code_url from create_mailbox response>"),
            ));
        }
        (None, None) => {
            steps.push(PlanStep::Http(http::RequestSpec::get(
                "email.health",
                "<未配置邮箱：设置 REG_MAIL_ENTRY 或 REG_MAIL_API_BASE_URL>/health",
            )));
            steps.push(PlanStep::Http(http::RequestSpec::post_json(
                "email.create_mailbox",
                "<未配置邮箱：POST {REG_MAIL_API_BASE_URL}/mailboxes>",
                None,
                None,
            )));
        }
    }

    // 1.5) 建立 authorize 会话状态的三步（缺任一步，下游 user/register 必 409）
    steps.push(PlanStep::Http(builder.warmup_spec()));
    steps.push(PlanStep::Http(builder.signin_openai_spec(
        &identity.email,
        "<csrfToken from warmup>",
        did,
        builder.auth_session_logging_id(),
    )));
    steps.push(PlanStep::Http(
        builder.authorize_init_spec("<authorize URL from signin（已补 login_hint/ccaps）>"),
    ));

    // 2) authorize/continue（**仅**落地 URL 判不出时的兜底探测；Python 主链路 0 次调用）
    steps.extend(sentinel_steps(
        sentinel::FLOW_AUTHORIZE_CONTINUE,
        did,
        lang,
    ));
    steps.push(PlanStep::Http(builder.authorize_continue(
        &identity.email,
        &st.token,
        "signup",
    )));

    // 3) 打开 create-account/password 文档
    steps.push(PlanStep::Http(
        builder.navigation(auth::PAGE_CREATE_ACCOUNT_PASSWORD),
    ));

    // 4) 设密码（sentinel: username_password_create）
    steps.extend(sentinel_steps(
        sentinel::FLOW_USERNAME_PASSWORD_CREATE,
        did,
        lang,
    ));
    steps.push(PlanStep::Http(builder.register_password(
        &identity.email,
        &identity.password,
        &st,
    )));

    // 5) 发码（sentinel: email_otp）
    steps.extend(sentinel_steps(sentinel::FLOW_EMAIL_OTP, did, lang));
    steps.push(PlanStep::Http(builder.send_otp(&st)));

    // 6) 取码（轮询邮箱，纯本地等待）
    steps.push(PlanStep::local(
        "email.wait_otp",
        format!(
            "轮询邮箱取 6 位验证码（最多 {}s，间隔 {}s）",
            cfg.otp_max_wait_secs, cfg.otp_poll_interval_secs
        ),
    ));

    // 7) 验证 OTP（sentinel: email_otp_validate，服务端要求 SO token）
    steps.extend(sentinel_steps(
        sentinel::FLOW_EMAIL_OTP_VALIDATE,
        did,
        lang,
    ));
    steps.push(PlanStep::Http(builder.verify_otp("<6 位邮箱验证码>", &st)));

    // 8) 创建账户（sentinel: oauth_create_account，要求 SO token）
    steps.extend(sentinel_steps(
        sentinel::FLOW_CREATE_ACCOUNT,
        did,
        lang,
    ));
    steps.push(PlanStep::Http(builder.create_account(&st)));

    // 9) workspace select → 跟随重定向 → callback → session → oauth/token
    steps.push(PlanStep::local(
        "auth.workspace",
        "取 create_account.continue_url；为空或落在 /workspace 时用 cookie \
         oai-client-auth-session（或页面 HTML）里的 workspace_id 调 workspace/select",
    ));
    steps.push(PlanStep::Http(
        builder.select_workspace("<workspace_id>"),
    ));
    steps.push(PlanStep::local(
        "auth.follow_redirect",
        "从 continue_url 逐跳 GET（最多 12 跳），捕获 /api/auth/callback/openai?code=…（不主动消费）",
    ));
    steps.push(PlanStep::Http(builder.navigation_from(
        "<continue_url from create_account>",
        &format!("{}/", auth::AUTH_BASE),
    )));
    steps.push(PlanStep::Http(builder.navigation_from(
        "<callback_url with code>",
        &format!("{}/", auth::AUTH_BASE),
    )));
    steps.push(PlanStep::Http(builder.chat_session()));
    steps.push(PlanStep::Http(auth::exchange_code_for_token(
        "<code from callback>",
        &auth::OAuthParams::default(),
    )));
    steps.push(PlanStep::local(
        "auth.access_token",
        "解析 oauth/token 的 access_token / id_token / refresh_token（缺失时回退 chatgpt session）",
    ));

    // 10) 可选 2FA
    if cfg.enable_2fa {
        steps.push(PlanStep::Http(twofa::mfa_info_spec(
            &builder,
            "<access_token>",
            &st,
        )));
        steps.push(PlanStep::Http(twofa::enroll_spec(
            &builder,
            "<access_token>",
            &st,
        )));
        steps.push(PlanStep::Local {
            label: "2fa.totp",
            detail: "用 enroll 返回的 secret 本地算 TOTP（RFC 6238）".to_string(),
        });
        steps.push(PlanStep::Http(twofa::activate_spec(
            &builder,
            "<access_token>",
            "<TOTP>",
            "<session_id>",
            &st,
        )));
    }

    // 11) 落库
    steps.push(PlanStep::local(
        "store.save_account",
        format!("写入 SQLite（{}）", cfg.db_path.display()),
    ));

    steps
}

/// 构造 dry-run 的 **HTTP** 请求计划（纯函数，不发请求）。
///
/// 只保留 HTTP 步骤（历史 API，`tests/flow_tests.rs` 依赖它）；要看含 sentinel
/// 本地步骤的完整计划请用 [`build_plan_steps`]。
pub fn build_plan(cfg: &RegisterConfig, identity: &RegisterIdentity) -> Vec<http::RequestSpec> {
    build_plan_steps(cfg, identity)
        .into_iter()
        .filter_map(|step| match step {
            PlanStep::Http(spec) => Some(spec),
            PlanStep::Local { .. } => None,
        })
        .collect()
}
