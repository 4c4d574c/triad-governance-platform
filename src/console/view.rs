use std::fmt::Write as _;

use uuid::Uuid;

use super::{
    OrgRow, Pager, PersonRow, Role, Session,
    accounts::ImportedAccount,
    applications::{AppRow, BindingRow},
    appointments::{AppointmentChangeRow, AppointmentRow},
    audit_policy::AuditPolicyRow,
    capabilities::CapabilityViewData,
    governance::{
        ActiveRuleRow, ApprovalAuditRow, ApprovalDetailRow, ApprovalSummaryRow, AuditEventRow,
        AuditFilter,
    },
    identity::IdentitySession,
    identity_sources::{ExternalBindingRow, SourceRow},
    level::{LevelChangeRow, LevelPolicyRow},
    menus::{MenuChangeRow, MenuDiffRow, MenuItemRow},
    mode::ModeChangeRow,
    operations::OperationRow,
    policies::{PolicyChangeRow, PolicyDiffRow, PolicyRuleRow},
    recovery::RecoveryRotationRow,
    roles::{GrantChangeRow, GrantRow, GroupRow, RoleRow},
    workbench::{WorkbenchAppointment, WorkbenchData},
};
use crate::condition::Condition;

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn document(title: &str, content: &str) -> String {
    format!(
        r##"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><meta name="theme-color" content="#f4f1ea"><title>{title} · 三员管理平台</title><link rel="stylesheet" href="/console/console.css"><script defer src="/console/console.js"></script></head><body><a class="skip" href="#main">跳到主要内容</a>{content}</body></html>"##,
        title = escape(title)
    )
}

fn brand_svg(dark: bool) -> &'static str {
    if dark {
        r##"<svg viewBox="0 0 34 34" width="34" height="34" aria-hidden="true" focusable="false"><rect width="34" height="34" rx="10" fill="#f4f1ea"/><rect x="8" y="9" width="18" height="3" rx="1.5" fill="#123a32"/><rect x="11" y="15.5" width="13" height="3" rx="1.5" fill="#123a32"/><rect x="8" y="22" width="16" height="3" rx="1.5" fill="#123a32"/><circle cx="25.8" cy="9.6" r="2.1" fill="#b5482f"/></svg>"##
    } else {
        r##"<svg viewBox="0 0 34 34" width="34" height="34" aria-hidden="true" focusable="false"><rect width="34" height="34" rx="10" fill="#123a32"/><rect x="8" y="9" width="18" height="3" rx="1.5" fill="#f4f1ea"/><rect x="11" y="15.5" width="13" height="3" rx="1.5" fill="#f4f1ea"/><rect x="8" y="22" width="16" height="3" rx="1.5" fill="#f4f1ea"/><circle cx="25.8" cy="9.6" r="2.1" fill="#d68a70"/></svg>"##
    }
}

fn brand(href: &str, dark: bool) -> String {
    let class = if dark {
        "brand brand-dark"
    } else {
        "brand brand-light"
    };
    format!(
        r##"<a class="{class}" href="{href}">{mark}<span class="brand-text"><strong>三员管理平台</strong><small>TRIAD GOVERNANCE</small></span></a>"##,
        mark = brand_svg(dark),
        href = escape(href)
    )
}

fn avatar_initial(username: &str) -> String {
    username
        .chars()
        .next()
        .map(|c| c.to_uppercase().collect::<String>())
        .unwrap_or_else(|| "·".to_owned())
}

fn badge(class: &str, label: &str) -> String {
    if class.is_empty() {
        format!(r##"<span class="badge">{}</span>"##, escape(label))
    } else {
        format!(r##"<span class="badge {class}">{}</span>"##, escape(label))
    }
}

fn render_notice(notice: Option<&str>, warning: bool) -> String {
    match notice {
        Some(text) => format!(
            r##"<p class="notice{}" role="status">{}</p>"##,
            if warning { " warn" } else { "" },
            escape(text)
        ),
        None => String::new(),
    }
}

fn pager_html(pager: &Pager) -> String {
    if pager.prev.is_none() && pager.next.is_none() {
        return String::new();
    }
    let mut html = String::from(r##"<nav class="pager" aria-label="分页">"##);
    if let Some(href) = &pager.prev {
        let _ = write!(
            html,
            r##"<a href="{}" rel="prev">← 上一页</a>"##,
            escape(href)
        );
    } else {
        html.push_str(r##"<span class="muted">← 上一页</span>"##);
    }
    if let Some(href) = &pager.next {
        let _ = write!(
            html,
            r##"<a class="next" href="{}" rel="next">下一页 →</a>"##,
            escape(href)
        );
    } else {
        html.push_str(r##"<span class="next muted">下一页 →</span>"##);
    }
    html.push_str("</nav>");
    html
}

fn role_label(code: &str) -> &'static str {
    match code {
        "system_admin" => Role::System.label(),
        "security_admin" => Role::Security.label(),
        "audit_admin" => Role::Audit.label(),
        _ => "未知岗位",
    }
}

fn mode_label(mode: &str) -> &'static str {
    if mode == "strict" {
        "严格模式"
    } else {
        "宽松模式"
    }
}

fn change_kind_label(kind: &str) -> &'static str {
    match kind {
        "group_replace" => "集团任命变更",
        "org_appoint" => "新增机构任命",
        "org_revoke" => "撤销机构任命",
        _ => "任命变更",
    }
}

fn level_badge(level: &str) -> String {
    match level {
        "standard" => badge("ok", "普通"),
        "core" => badge("clay-dot plain", "核心"),
        _ => badge("", "高风险"),
    }
}

fn effect_badge(effect: &str) -> String {
    if effect == "allow" {
        badge("ok", "允许")
    } else {
        badge("danger", "明确禁止")
    }
}

fn approval_status_label(status: &str) -> &'static str {
    match status {
        "pending" => "待复核",
        "applied" => "已生效",
        "failed" => "执行失败",
        "rejected" => "已拒绝",
        "withdrawn" => "已撤回",
        "revoked" => "已撤销",
        _ => "全部",
    }
}

fn approval_status_badge(status: &str) -> String {
    let class = match status {
        "pending" => "",
        "applied" => "ok",
        "failed" | "rejected" => "danger",
        _ => "muted",
    };
    badge(class, approval_status_label(status))
}

fn account_status(active: bool, revocation_pending: bool) -> String {
    if active {
        badge("ok", "启用")
    } else if revocation_pending {
        badge("", "停用待完成")
    } else {
        badge("muted", "已停用")
    }
}

fn render_condition_value(
    attribute: &str,
    value: &serde_json::Value,
    organizations: &[(Uuid, String)],
) -> String {
    if attribute == "organization_id"
        && let Some(raw) = value.as_str()
        && let Ok(id) = Uuid::parse_str(raw)
        && let Some((_, name)) = organizations.iter().find(|(oid, _)| *oid == id)
    {
        return escape(name);
    }
    match value {
        serde_json::Value::String(text) => escape(text),
        other => escape(&other.to_string()),
    }
}

fn describe_condition(condition: &Condition, organizations: &[(Uuid, String)]) -> String {
    condition
        .all
        .iter()
        .map(|predicate| match predicate {
            crate::condition::Predicate::Eq { attribute, value } => format!(
                "{} = {}",
                escape(attribute),
                render_condition_value(attribute, value, organizations)
            ),
            crate::condition::Predicate::In { attribute, values } => format!(
                "{} 属于 {}",
                escape(attribute),
                values
                    .iter()
                    .map(|value| render_condition_value(attribute, value, organizations))
                    .collect::<Vec<_>>()
                    .join("、")
            ),
            crate::condition::Predicate::EqSubject { attribute } => {
                format!("{} = 当前主体", escape(attribute))
            }
        })
        .collect::<Vec<_>>()
        .join(" 且 ")
}

fn hhmm(timestamp: &str) -> &str {
    timestamp.get(11..16).unwrap_or(timestamp)
}

fn time_meta(timestamp: &str) -> (String, String) {
    let mut parts = timestamp.split_whitespace();
    let date = parts.next().unwrap_or("—").to_owned();
    let time = parts.next().unwrap_or("—").to_owned();
    (date, time)
}

fn activity_class(event_type: &str) -> &'static str {
    if event_type.starts_with("console.") {
        "ok"
    } else if event_type.starts_with("decision.") || event_type.starts_with("authorization.") {
        "info"
    } else if event_type.starts_with("application.") || event_type.starts_with("system.") {
        "muted"
    } else {
        ""
    }
}

fn activity_text(event_type: &str) -> String {
    let text = match event_type {
        "governance.request_submitted" => "提交了动作授权申请",
        "governance.request_approved" => "批准了动作授权申请",
        "governance.request_applied" => "动作授权申请已生效",
        "governance.request_rejected" => "拒绝了动作授权申请",
        "governance.request_withdrawn" => "撤回了动作授权申请",
        "grant.created" => "授予了动作授权",
        "grant.revoked" => "撤销了动作授权",
        "role.grant.approved" | "role.grant_applied" => "批准了角色授予",
        "role.grant.submitted" => "提交了角色授予申请",
        "application.key_rotated" => "轮换了应用的签名公钥",
        "application.registered" => "登记了接入应用",
        "application.credential_rotated" => "轮换了应用凭据",
        "identity_source.created" => "登记了外部身份源",
        "person.created" => "登记了人员",
        "person.organization_changed" => "调整了人员所属组织",
        "identity_source.disabled" => "停用了外部身份源",
        "console.login" => "登录了控制台",
        "console.mfa_verified" | "console.mfa.verified" => "完成了多因素验证",
        "console.mfa_enabled" => "启用了多因素认证",
        "console.mfa_disabled" => "停用了多因素认证",
        "authorization.expired" => "自动失效过期授权",
        "recovery.rotation_submitted" => "提交了恢复凭据轮换申请",
        "recovery.rotation_applied" => "批准并签发了新恢复凭据",
        "recovery.applied" => "执行了离线恢复",
        _ => return event_type.to_owned(),
    };
    text.to_owned()
}

fn topbar(session: &Session, title: &str) -> String {
    let mode_class = if session.mode == "strict" {
        "pill-mode-strict"
    } else {
        "pill-mode-relaxed"
    };
    let mfa = if session.mfa_enabled {
        r##"<span class="pill pill-mfa-on">MFA 已启用</span>"##.to_owned()
    } else {
        r##"<span class="pill pill-mfa-off">MFA 未启用</span>"##.to_owned()
    };
    format!(
        r##"<header class="topbar"><div class="crumb"><span class="crumb-root">治理控制台</span><span class="sep">/</span><strong>{title}</strong></div>
        <div class="topbar-right"><span class="search-hint" aria-hidden="true"><span>检索人员、操作或事件</span><kbd>⌘ K</kbd></span><span class="pill {mode_class}">{mode}</span>{mfa}</div></header>"##,
        title = escape(title),
        mode = mode_label(&session.mode)
    )
}

fn sidebar(session: &Session, current_path: &str) -> String {
    let mut nav = String::new();
    for (index, (path, label)) in session.role.nav_items().iter().enumerate() {
        let current = if *path == current_path {
            r##" aria-current="page""##
        } else {
            ""
        };
        let _ = write!(
            nav,
            r##"<a class="side-link" href="{path}"{current}><span class="num">{n:02}</span><span class="label">{label}</span><span class="marker" aria-hidden="true"></span></a>"##,
            n = index + 1,
            label = escape(label),
        );
    }
    let scope_text = if session.scope.is_some() {
        "机构范围"
    } else {
        "集团范围"
    };
    format!(
        r##"<aside class="sidebar">{brand}
        <div class="side-role"><span class="side-kicker">当前岗位</span><strong>{role}</strong><span class="side-scope">{scope} · {mode}</span></div>
        <div class="side-rule"></div>
        <nav class="side-nav" aria-label="岗位导航">{nav}</nav>
        <div class="side-spacer"></div>
        <div class="side-footer-rule"></div>
        <div class="side-user"><span class="avatar" aria-hidden="true">{initial}</span><div class="side-user-text"><strong>{user}</strong><span>{role} · {scope}</span></div>
          <form method="post" action="/console/logout"><input type="hidden" name="csrf" value="{csrf}"><button class="icon-btn" type="submit" aria-label="退出" title="退出"><svg viewBox="0 0 16 16" aria-hidden="true" focusable="false"><path d="M6 2.5h5.5a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H6M2.5 8h7.5M7.5 5.2 10.3 8l-2.8 2.8" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg></button></form>
        </div></aside>"##,
        brand = brand("/console/workbench", true),
        role = session.role.label(),
        scope = scope_text,
        mode = mode_label(&session.mode),
        initial = escape(&avatar_initial(&session.username)),
        user = escape(&session.username),
        csrf = session.csrf(),
    )
}

fn shell(
    session: &Session,
    list_page: bool,
    current_path: &str,
    overline: &str,
    title: &str,
    subtitle: &str,
    actions: &str,
    body: &str,
) -> String {
    let content = format!(
        r##"<div class="shell{list_class}">{sidebar}<div class="main-col">{topbar}
        <main id="main" class="workspace"><header class="page-head"><div class="ph-copy"><div class="overline">{overline}</div><h1>{title}</h1><p class="page-subtitle">{subtitle}</p></div>{actions}</header>{body}</main></div></div>"##,
        list_class = if list_page { " list-page" } else { "" },
        sidebar = sidebar(session, current_path),
        topbar = topbar(session, title),
        overline = escape(overline),
        title = escape(title),
        subtitle = escape(subtitle),
        actions = if actions.is_empty() {
            String::new()
        } else {
            format!(r##"<div class="ph-actions">{actions}</div>"##)
        },
        body = body
    );
    document(title, &content)
}

fn public_bar(note: &str, href: &str) -> String {
    format!(
        r##"<header class="public-bar"><div class="public-bar-inner">{brand}<span class="public-note">{note}</span></div></header>"##,
        brand = brand(href, false),
        note = escape(note)
    )
}

fn password_toggle() -> &'static str {
    r##"<button class="input-action" type="button" data-toggle-password aria-pressed="false">显示</button>"##
}

fn otp_widget(name: &str, aria_label: &str, small: bool) -> String {
    let class = if small { "otp sm" } else { "otp" };
    let mut cells = String::new();
    for _ in 0..6 {
        cells.push_str(r##"<span class="otp-cell" aria-hidden="true"></span>"##);
    }
    format!(
        r##"<div class="{class}" data-otp><input class="otp-real" type="text" name="{name}" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" autocomplete="one-time-code" aria-label="{aria}" required>{cells}</div>"##,
        class = class,
        name = escape(name),
        aria = escape(aria_label),
        cells = cells
    )
}

/* ============================== Public entry pages ============================== */

pub fn setup() -> String {
    let body = format!(
        r##"<div class="setup-shell">
  <aside class="setup-side">
    {brand}
    <div class="overline">INITIALIZATION</div>
    <div class="setup-steps">
      <div class="setup-step active"><span class="n">01</span><strong>集团与模式</strong><small>当前</small></div>
      <div class="setup-step"><span class="n">02</span><strong>首批三员</strong><small>待填写</small></div>
      <div class="setup-step"><span class="n">03</span><strong>恢复联系人</strong><small>待填写</small></div>
      <div class="setup-step"><span class="n">04</span><strong>完成初始化</strong><small>待确认</small></div>
    </div>
    <div class="setup-side-card"><strong>一次性初始化</strong><p>初始化仅可执行一次。<br>完成后将一次性显示两名恢复联系人的恢复凭据。</p></div>
    <div class="setup-side-foot">TRIAD / SETUP</div>
  </aside>
  <main id="main" class="setup-main"><div class="setup-inner">
    <header class="setup-header"><div><div class="overline">INITIALIZATION / 00</div><h1>初始化平台</h1><p class="page-subtitle">设置集团、首批三员与恢复联系人。所有内容在同一事务中生效。</p></div><div class="setup-topnote">初始化向导 / 仅限部署负责人</div></header>
    <form id="setup-form" method="post" action="/console/setup">
      <section class="card setup-card">
        <div class="setup-card-head"><span class="n">01</span><h2>集团</h2><p>定义治理主体的名称与复核模式。</p></div>
        <div class="form-grid">
          <div class="field"><label for="setup-name">集团名称</label><input id="setup-name" name="name" maxlength="160" placeholder="例如 华东集团" required></div>
          <div class="field"><label for="setup-token">一次性初始化凭据</label><span class="input-wrap"><input id="setup-token" name="setup_token" type="password" autocomplete="off" maxlength="256" placeholder="粘贴部署时生成的 setup token" required>{password_toggle}</span></div>
        </div>
        <div class="mode-line" style-placeholder><span class="lbl">治理模式</span>
          <div class="segmented">
            <label><input type="radio" name="mode" value="strict" checked><span>严格模式</span></label>
            <label><input type="radio" name="mode" value="relaxed"><span>宽松模式</span></label>
          </div>
        </div>
        <p class="field-hint" style-placeholder>严格模式：同一人不能在重叠范围兼任三员岗位；宽松模式允许兼任并标记同人跨岗位复核。</p>
      </section>
      <section class="card setup-card">
        <div class="setup-card-head"><span class="n">02</span><h2>首批三员</h2><p>人员标识使用小写字母、数字、点、连字符或下划线；密码 12–128 位。</p></div>
        <div class="three-cards">
          <div class="subcard">
            <div class="subcard-head"><strong>01　系统管理员</strong><small>SYSTEM ADMIN</small></div>
            <div class="field"><label for="setup-sys-user">人员标识</label><input id="setup-sys-user" name="system_admin" maxlength="100" autocomplete="off" placeholder="例如 chen.zhixing" aria-label="系统管理员标识" required></div>
            <div class="field"><label for="setup-sys-pass">初始密码</label><input id="setup-sys-pass" name="system_password" type="password" minlength="12" maxlength="128" autocomplete="new-password" placeholder="至少 12 位" aria-label="系统管理员密码" required></div>
          </div>
          <div class="subcard">
            <div class="subcard-head"><strong>02　安全管理员</strong><small>SECURITY ADMIN</small></div>
            <div class="field"><label for="setup-sec-user">人员标识</label><input id="setup-sec-user" name="security_admin" maxlength="100" autocomplete="off" placeholder="例如 zhou.yan" aria-label="安全管理员标识" required></div>
            <div class="field"><label for="setup-sec-pass">初始密码</label><input id="setup-sec-pass" name="security_password" type="password" minlength="12" maxlength="128" autocomplete="new-password" placeholder="至少 12 位" aria-label="安全管理员密码" required></div>
          </div>
          <div class="subcard">
            <div class="subcard-head"><strong>03　审计管理员</strong><small>AUDIT ADMIN</small></div>
            <div class="field"><label for="setup-aud-user">人员标识</label><input id="setup-aud-user" name="audit_admin" maxlength="100" autocomplete="off" placeholder="例如 lin.wan" aria-label="审计管理员标识" required></div>
            <div class="field"><label for="setup-aud-pass">初始密码</label><input id="setup-aud-pass" name="audit_password" type="password" minlength="12" maxlength="128" autocomplete="new-password" placeholder="至少 12 位" aria-label="审计管理员密码" required></div>
          </div>
        </div>
      </section>
      <section class="card setup-card">
        <div class="setup-card-head"><span class="n">03</span><h2>恢复联系人</h2><p>两名不同人员分别保管凭据；离线恢复必须由两人先后确认。</p></div>
        <div class="form-grid">
          <div class="field"><label for="setup-rec-first">第一位联系人标识</label><input id="setup-rec-first" name="recovery_first" maxlength="100" autocomplete="off" placeholder="例如 recovery.lin" required></div>
          <div class="field"><label for="setup-rec-second">第二位联系人标识</label><input id="setup-rec-second" name="recovery_second" maxlength="100" autocomplete="off" placeholder="例如 recovery.zhou" required></div>
        </div>
        <p class="field-hint">初始化成功后，凭据只显示一次，请离线交给两位联系人分别保管。</p>
      </section>
      <div class="setup-actions">
        <div class="copy"><strong>完成后</strong><p>一次性显示恢复凭据 → 前往登录控制台</p><small>提交即写入首批人员、三员任命、恢复联系人与审计事件；不可重复初始化。</small></div>
        <button class="btn btn-primary btn-lg" type="submit"><span>完成初始化</span><span aria-hidden="true">→</span></button>
      </div>
    </form>
  </div></main>
</div>"##,
        brand = brand("/console/setup", true),
        password_toggle = password_toggle(),
    )
    .replace(" style-placeholder", "");
    document("初始化平台", &body)
}

pub fn login(organizations: &[(Uuid, String)]) -> String {
    let mut options = String::from(r##"<option value="">集团范围</option>"##);
    for (id, name) in organizations {
        let _ = write!(
            options,
            r##"<option value="{id}">{}</option>"##,
            escape(name)
        );
    }
    let body = format!(
        r##"<div class="auth-split">
  <aside class="auth-side">
    {brand}
    <section class="auth-hero">
      <div class="overline light">SECURE ACCESS &nbsp;/&nbsp; 01</div>
      <p class="hero-title">进入治理现场。</p>
      <p class="hero-lead">以岗位为边界，以复核为秩序。</p>
      <p class="hero-lines">每一次访问、授权与变更，<br>都留在同一条可追溯的证据链上。</p>
    </section>
    <div class="auth-principles">
      <div class="principle"><span class="n">01</span><strong>系统管理</strong><span>建设与配置</span></div>
      <div class="principle"><span class="n">02</span><strong>安全管理</strong><span>复核与批准</span></div>
      <div class="principle"><span class="n">03</span><strong>审计管理</strong><span>查证与留痕</span></div>
    </div>
    <div class="auth-side-foot"><p>三权分置 · 相互制衡 · 全程留痕</p><small>TRIAD GOVERNANCE&nbsp;&nbsp;/&nbsp;&nbsp;SECURE CONSOLE</small></div>
  </aside>
  <main id="main" class="auth-main">
    <div class="auth-note">安全控制台&nbsp;&nbsp;/&nbsp;&nbsp;受保护访问</div>
    <div class="auth-box">
      <div class="overline">LOGIN&nbsp;&nbsp;/&nbsp;&nbsp;岗位身份</div>
      <h1>登录控制台</h1>
      <p class="auth-sub">选择本次登录的岗位与管理范围。<br>会话权限将严格限定在该范围内。</p>
      <form class="auth-form" method="post" action="/console/login">
        <div class="field"><label for="login-username">人员标识</label><input id="login-username" name="username" autocomplete="username" maxlength="100" placeholder="例如 chen.zhixing" required></div>
        <div class="field"><label for="login-password">密码</label><span class="input-wrap"><input id="login-password" name="password" type="password" autocomplete="current-password" maxlength="128" placeholder="输入口令" required>{password_toggle}</span></div>
        <div class="two">
          <div class="field"><label for="login-role">本次登录岗位</label><select id="login-role" name="role" required><option value="system_admin">系统管理员</option><option value="security_admin">安全管理员</option><option value="audit_admin">审计管理员</option></select></div>
          <div class="field"><label for="login-org">管理范围</label><select id="login-org" name="organization">{options}</select></div>
        </div>
        <div class="mfa-row">
          <div class="field"><label for="login-totp">多因素验证码（选填）</label><input id="login-totp" name="totp" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="6 位数字"></div>
          <span class="field-hint">已启用 MFA 时必填。</span>
        </div>
        <button class="btn btn-primary xl full" type="submit" aria-label="登录"><span>登录控制台</span><span aria-hidden="true" style-placeholder>→</span></button>
      </form>
      <div class="auth-links"><a class="text-link" href="/login"><span>普通人员统一登录</span><span aria-hidden="true">→</span></a><a class="text-link muted" href="/console/setup"><span>首次部署？初始化平台</span><span aria-hidden="true">→</span></a><a class="text-link muted" href="/recovery">离线恢复 <span aria-hidden="true">→</span></a></div>
      <div class="auth-rule"></div>
      <p class="auth-status">会话绑定岗位与管理范围；敏感写入前需完成近期多因素验证。</p>
    </div>
    <div class="auth-foot meta">TRIAD GOVERNANCE&nbsp;&nbsp;/&nbsp;&nbsp;LOGIN</div>
  </main>
</div>"##,
        brand = brand("/console/login", true),
        options = options,
        password_toggle = password_toggle(),
    )
    .replace(" style-placeholder", "");
    document("登录控制台", &body)
}

pub fn identity_login(next: &str, notice: Option<&str>, error: Option<&str>) -> String {
    let mut alert = String::new();
    if let Some(message) = error {
        let _ = write!(
            alert,
            r##"<p class="notice warn" role="alert">{}</p>"##,
            escape(message)
        );
    } else if let Some(message) = notice {
        let _ = write!(
            alert,
            r##"<p class="notice" role="status">{}</p>"##,
            escape(message)
        );
    }
    let body = format!(
        r##"<div class="auth-split">
  <aside class="auth-side">
    {brand}
    <section class="auth-hero">
      <div class="overline light">UNIFIED IDENTITY &nbsp;/&nbsp; 01</div>
      <p class="hero-title">一次登录，<br>连接所有应用。</p>
      <p class="hero-lead">平台统一确认人员身份，应用按策略授权。</p>
      <p class="hero-lines">登录后自动建立应用身份绑定，<br>不再需要逐个登记应用用户。</p>
    </section>
    <div class="auth-principles">
      <div class="principle"><span class="n">01</span><strong>统一认证</strong><span>平台人员账号</span></div>
      <div class="principle"><span class="n">02</span><strong>自动绑定</strong><span>首次登录完成</span></div>
      <div class="principle"><span class="n">03</span><strong>按策略授权</strong><span>最小权限</span></div>
    </div>
    <div class="auth-side-foot"><p>统一身份 · 应用互通 · 全程留痕</p><small>TRIAD IDENTITY&nbsp;&nbsp;/&nbsp;&nbsp;UNIFIED SIGN-IN</small></div>
  </aside>
  <main id="main" class="auth-main">
    <div class="auth-note">统一身份&nbsp;&nbsp;/&nbsp;&nbsp;人员登录</div>
    <div class="auth-box">
      <div class="overline">UNIFIED IDENTITY&nbsp;&nbsp;/&nbsp;&nbsp;SIGN IN</div>
      <h1>登录统一身份</h1>
      <p class="auth-sub">使用平台人员账号登录。<br>验证通过后将返回发起登录的应用。</p>
      {alert}
      <form class="auth-form" method="post" action="/login">
        <input type="hidden" name="next" value="{next}">
        <div class="field"><label for="identity-username">人员标识</label><input id="identity-username" name="username" autocomplete="username" maxlength="100" placeholder="例如 li-ming" required></div>
        <div class="field"><label for="identity-password">口令</label><span class="input-wrap"><input id="identity-password" name="password" type="password" autocomplete="current-password" maxlength="128" placeholder="输入口令" required>{password_toggle}</span></div>
        <div class="mfa-row">
          <div class="field"><label for="identity-totp">多因素验证码（选填）</label><input id="identity-totp" name="totp" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="6 位数字"></div>
          <span class="field-hint">账号已启用 MFA 时必填。</span>
        </div>
        <button class="btn btn-primary xl full" type="submit"><span>登录并继续</span><span aria-hidden="true">→</span></button>
      </form>
      <div class="auth-links"><a class="text-link" href="/console/login"><span>管理岗位登录</span><span aria-hidden="true">→</span></a><span class="hint">忘记口令请联系系统管理员</span></div>
      <div class="auth-rule"></div>
      <p class="auth-status">登录即表示使用本人在平台的统一身份；所有登录与授权行为均会留痕。</p>
    </div>
    <div class="auth-foot meta">TRIAD IDENTITY&nbsp;&nbsp;/&nbsp;&nbsp;UNIFIED SIGN-IN</div>
  </main>
</div>"##,
        brand = brand("/login", true),
        next = escape(next),
        alert = alert,
        password_toggle = password_toggle(),
    );
    document("登录统一身份", &body)
}

pub(super) fn identity_account(
    session: &IdentitySession,
    organization: Option<&str>,
    notice: Option<&str>,
) -> String {
    let csrf = session.csrf();
    let body = format!(
        r##"{bar}<main id="main" class="center-page"><section class="card center-card" aria-labelledby="identity-account-title">
          <div class="overline">UNIFIED IDENTITY&nbsp;&nbsp;/&nbsp;&nbsp;ACCOUNT</div>
          <h1 id="identity-account-title">已登录统一身份</h1>
          <p class="lead">当前以平台人员身份登录，可用于访问已接入统一登录的应用。</p>
          {notice_html}
          <dl class="meta-grid">
            <div><dt>人员标识</dt><dd><code class="code-inline">{username}</code></dd></div>
            <div><dt>所属组织</dt><dd>{organization}</dd></div>
            <div><dt>登录状态</dt><dd>{status}</dd></div>
          </dl>
          <div class="center-actions">
            <a class="btn btn-primary" href="/account/password"><span>修改登录口令</span><span aria-hidden="true">→</span></a>
            <form method="post" action="/logout"><input type="hidden" name="csrf" value="{csrf}"><button class="btn secondary" type="submit">退出登录</button></form>
          </div>
          <p class="hint">普通人员账号仅用于统一登录与授权判定，不能进入管理控制台。如需管理平台，请使用<a class="text-link" href="/console/login">管理岗位登录</a>。</p>
        </section></main>"##,
        bar = public_bar("统一身份 / 当前账号", "/account"),
        notice_html = render_notice(notice, false),
        username = escape(&session.username),
        organization = escape(organization.unwrap_or("未分配")),
        status = badge("ok", "已登录"),
        csrf = escape(&csrf),
    );
    document("统一身份账号", &body)
}

pub(super) fn identity_password(
    session: &IdentitySession,
    required: bool,
    next: &str,
    error: Option<&str>,
) -> String {
    let csrf = session.csrf();
    let banner = if required {
        r##"<p class="notice" role="status">首次登录需先修改初始口令，修改后才能继续访问应用。</p>"##.to_owned()
    } else {
        String::new()
    };
    let alert = error
        .map(|message| {
            format!(
                r##"<p class="notice warn" role="alert">{}</p>"##,
                escape(message)
            )
        })
        .unwrap_or_default();
    let secondary = if required {
        format!(
            r##"<form method="post" action="/logout"><input type="hidden" name="csrf" value="{csrf}"><button class="btn ghost" type="submit">退出登录</button></form>"##,
            csrf = escape(&csrf)
        )
    } else {
        r##"<a class="btn ghost" href="/account">返回当前账号</a>"##.to_owned()
    };
    let body = format!(
        r##"{bar}<main id="main" class="center-page"><section class="card center-card" aria-labelledby="identity-password-title">
          <div class="overline">UNIFIED IDENTITY&nbsp;&nbsp;/&nbsp;&nbsp;PASSWORD</div>
          <h1 id="identity-password-title">修改登录口令</h1>
          <p class="lead">人员标识：<code class="code-inline">{username}</code></p>
          {banner}{alert}
          <form class="identity-form" method="post" action="/account/password">
            <input type="hidden" name="csrf" value="{csrf}">
            <input type="hidden" name="next" value="{next}">
            <div class="field"><label for="identity-current-password">当前口令</label><span class="input-wrap"><input id="identity-current-password" name="current_password" type="password" autocomplete="current-password" maxlength="128" required>{password_toggle}</span></div>
            <div class="field"><label for="identity-new-password">新口令</label><span class="input-wrap"><input id="identity-new-password" name="new_password" type="password" autocomplete="new-password" minlength="12" maxlength="128" placeholder="12–128 个字符" required>{password_toggle}</span></div>
            <div class="field"><label for="identity-confirm-password">确认新口令</label><input id="identity-confirm-password" name="confirm_password" type="password" autocomplete="new-password" minlength="12" maxlength="128" required></div>
            <p class="hint">口令长度为 12–128 个字符。修改后，该人员的其他登录会话将失效。</p>
            <div class="actions"><button class="btn btn-primary" type="submit">保存新口令</button></div>
          </form>
          <div class="actions">{secondary}</div>
        </section></main>"##,
        bar = public_bar("统一身份 / 修改登录口令", "/account"),
        username = escape(&session.username),
        banner = banner,
        alert = alert,
        csrf = escape(&csrf),
        next = escape(next),
        password_toggle = password_toggle(),
        secondary = secondary,
    );
    document("修改登录口令", &body)
}

pub fn error(title: &str, details: &str, back: &str) -> String {
    if title == "403" {
        return access_denied();
    }
    let body = format!(
        r##"{bar}<main id="main" class="generic-error"><div class="overline">REQUEST&nbsp;&nbsp;/&nbsp;&nbsp;NOT COMPLETED</div><h1>{title}</h1><div class="detail-box">{details}</div><div class="actions"><a class="btn btn-primary" href="{back}"><span>返回控制台</span><span aria-hidden="true">→</span></a></div></main>"##,
        bar = public_bar("请求未完成 / 受保护访问", "/console/login"),
        title = escape(title),
        details = escape(details),
        back = escape(back),
    );
    document(title, &body)
}

fn access_denied() -> String {
    let body = format!(
        r##"{bar}
<main id="main" class="error-page">
  <div class="error-layout">
    <section class="error-copy">
      <div class="overline">ACCESS BOUNDARY&nbsp;&nbsp;/&nbsp;&nbsp;403</div>
      <div class="error-code">403</div>
      <h1>此页面不在当前岗位的职责范围内。</h1>
      <p>当前会话不具备该页面的岗位职责；此次访问未改变任何数据。</p>
      <p>如需访问，请返回工作台，或使用对应岗位重新登录。</p>
      <div class="actions"><a class="btn btn-primary" href="/console/workbench"><span>返回我的工作台</span><span aria-hidden="true">→</span></a><a class="btn secondary" href="/console/login">切换岗位</a></div>
      <div class="error-rule"></div>
      <p class="fine">会话保持有效 · 未发生任何数据变更 · 事件已留痕</p>
      <p class="fine">如需访问该页面，请退出并使用具有对应岗位的账号重新登录。</p>
    </section>
    <aside class="card error-card" aria-labelledby="boundary-title">
      <header class="card-head"><h2 id="boundary-title">职责边界</h2><span class="meta">SEPARATION OF POWERS</span></header>
      <div class="boundary-list">
        <div class="boundary-row"><span class="n">01</span><div><strong>系统管理员</strong><small>建设与配置</small></div><div class="chips"><span class="tag">人员与组织</span><span class="tag">应用接入</span><span class="tag">菜单 / 策略</span><span class="tag">接入能力</span></div></div>
        <div class="boundary-row"><span class="n">02</span><div><strong>安全管理员</strong><small>复核与批准</small></div><div class="chips"><span class="tag">审批收件箱</span><span class="tag">授权管理</span><span class="tag">三员任命</span><span class="tag">受管操作</span><span class="tag current-tag">应用接入 ×</span></div></div>
        <div class="boundary-row"><span class="n">03</span><div><strong>审计管理员</strong><small>查证与留痕</small></div><div class="chips"><span class="tag">审计记录</span><span class="tag">审计粒度</span><span class="tag">多因素认证</span></div></div>
      </div>
      <div class="boundary-foot"><p>每个岗位只看到完成其职责所需的最少页面。</p><p>越权访问不会改变任何数据，但会被完整记录。</p></div>
    </aside>
  </div>
</main>"##,
        bar = public_bar("访问受限 / 403", "/console/login")
    );
    document("403 · 访问受限", &body)
}

/* ============================== Workbench ============================== */

fn wb_appointment<'a>(data: &'a WorkbenchData, role: &str) -> Option<&'a WorkbenchAppointment> {
    data.appointments
        .iter()
        .find(|row| row.role == role && !row.scoped)
        .or_else(|| data.appointments.iter().find(|row| row.role == role))
}

pub(super) fn workbench(session: &Session, data: &WorkbenchData) -> String {
    let csrf = session.csrf();
    let mut body = String::new();
    let scope_text = if session.scope.is_some() {
        "机构范围"
    } else {
        "集团范围"
    };
    let week_delta = if data.week_delta == 0 {
        "与上周持平".to_owned()
    } else if data.week_delta > 0 {
        format!("较上周 +{}", data.week_delta)
    } else {
        format!("较上周 {}", data.week_delta)
    };
    let risk_foot = if data.risk_events == 0 {
        "无阻断性异常".to_owned()
    } else {
        format!("{} 项失败待排查", data.risk_events)
    };
    let _ = write!(
        body,
        r##"<div class="stat-row">
          <article class="stat"><span class="stat-label">有效人员</span><strong class="stat-value">{active_people}</strong><span class="stat-corner">共 {total_people} 人</span><span class="stat-foot">覆盖 {org_count} 个组织</span></article>
          <article class="stat accent-clay"><span class="stat-label">待复核申请</span><strong class="stat-value">{pending}</strong><span class="stat-corner clay">{pending_corner}</span><span class="stat-foot">{overdue} 项超过 24 小时</span></article>
          <article class="stat"><span class="stat-label">本周授权</span><strong class="stat-value">{week_grants}</strong><span class="stat-corner">允许 {week_allow} · 禁止 {week_deny}</span><span class="stat-foot">{week_delta}</span></article>
          <article class="stat accent-ok"><span class="stat-label">风险事件</span><strong class="stat-value">{risk_events}</strong><span class="stat-corner ok">过去 7 天</span><span class="stat-foot">{risk_foot}</span></article>
        </div>
        <div class="wb-grid"><div class="stack">
          <section class="card list-card" aria-labelledby="wb-pending-title">
            <div class="wb-panel-head"><h2 id="wb-pending-title">待处理</h2><a class="text-link" href="/console/approvals?status=pending"><span>打开审批收件箱</span><span class="arrow" aria-hidden="true">→</span></a></div>
            <div class="wb-tabs">
              <a class="wb-tab active" href="/console/approvals?status=pending">待复核 <b>{pending}</b></a>
              <a class="wb-tab" href="/console/menus">草稿 <b>{draft_changes}</b></a>
              <a class="wb-tab" href="/console/recovery-rotation">待轮换 <b>{pending_rotations}</b></a>
            </div>
            <div class="wb-pending-rule"></div>"##,
        active_people = data.active_people,
        total_people = data.total_people,
        org_count = data.org_count,
        pending = data.pending_approvals,
        pending_corner = if data.pending_approvals > 0 {
            "需处理"
        } else {
            "无待办"
        },
        overdue = data.overdue_approvals,
        week_grants = data.week_grants,
        week_allow = data.week_allow,
        week_deny = data.week_deny,
        week_delta = week_delta,
        risk_events = data.risk_events,
        risk_foot = risk_foot,
        draft_changes = data.draft_changes,
        pending_rotations = data.pending_rotations,
    );
    if data.queue.is_empty() {
        body.push_str(
            r##"<div class="wb-queue"><div class="table-empty">当前没有待复核申请。新申请提交后会出现在这里。</div></div>"##,
        );
    } else {
        body.push_str(r##"<div class="wb-queue">"##);
        for (index, row) in data.queue.iter().enumerate() {
            let effect_text = if row.effect == "allow" {
                "允许"
            } else {
                "明确禁止"
            };
            let mut sub = format!(
                "{} 提交 · 目标人员 {} · {}",
                escape(&row.requester_username),
                escape(&row.target_username),
                describe_condition(&row.scope, &data.organizations)
            );
            if row.same_person_cross_role {
                sub.push_str(r##" <span class="tag amber">跨岗位</span>"##);
            }
            let _ = write!(
                body,
                r##"<a class="wb-item{selected}" href="/console/approvals?status=pending&amp;id={op}"><span class="n">{n:02}</span><div><div class="title">{app} · {effect_text}</div><div class="sub">{sub}</div><div class="idline">操作 ID &nbsp;{short}</div></div><span class="time">{time} UTC</span><span class="badge">待复核</span><span class="arrow" aria-hidden="true">→</span></a>"##,
                selected = if index == 0 { " selected" } else { "" },
                op = row.operation_id,
                n = index + 1,
                app = escape(&row.application_id),
                short = &row.operation_id.to_string()[..8],
                time = hhmm(&row.created_at),
            );
        }
        body.push_str("</div>");
    }
    body.push_str(r##"<div class="wb-pending-foot"><span class="meta">按提交时间倒序 · 最新在前</span><a class="text-link" href="/console/approvals?status=pending"><span>查看全部</span><span aria-hidden="true">→</span></a></div></section>"##);

    // Recent activity
    body.push_str(r##"<section class="card list-card" aria-labelledby="wb-activity-title"><div class="wb-panel-head"><h2 id="wb-activity-title">最近治理动态</h2><span class="meta">实时 &nbsp;·&nbsp; 审计留痕</span></div><div class="wb-pending-rule"></div><div class="wb-activity">"##);
    if data.activity.is_empty() {
        body.push_str(r##"<div class="table-empty">当前管理范围内暂无治理动态。</div>"##);
    } else {
        for row in &data.activity {
            let _ = write!(
                body,
                r##"<div class="activity-row"><span class="activity-dot {cls}" aria-hidden="true"></span><div class="activity-main"><strong>{actor}</strong>{text}<span class="code">{event_type} · {target}</span></div><span class="activity-time">{display}</span></div>"##,
                cls = activity_class(&row.event_type),
                actor = escape(&row.actor),
                text = escape(&activity_text(&row.event_type)),
                event_type = escape(&row.event_type),
                target = escape(&row.target),
                display = row.occurred_at.get(11..).unwrap_or(&row.occurred_at),
            );
        }
    }
    body.push_str("</div></section></div>");

    // Right column
    let mode_badge = if session.mode == "strict" {
        badge("ok", "严格模式")
    } else {
        badge("", "宽松模式")
    };
    let _ = write!(
        body,
        r##"<div class="stack"><section class="card" aria-labelledby="wb-appt-title"><div class="wb-side-title"><h2 id="wb-appt-title">三员任命</h2>{mode_badge}</div><div class="wb-appointments">"##
    );
    for (index, role_code) in ["system_admin", "security_admin", "audit_admin"]
        .iter()
        .enumerate()
    {
        let appointment = wb_appointment(data, role_code);
        let (username, status_badge, scope_label) = match appointment {
            Some(row) if row.active => (
                escape(&row.username),
                badge("ok", "在任"),
                escape(&row.scope_label),
            ),
            Some(row) => (
                escape(&row.username),
                badge("danger", "已停用"),
                escape(&row.scope_label),
            ),
            None => ("未任命".to_owned(), badge("muted", "空缺"), "—".to_owned()),
        };
        let _ = write!(
            body,
            r##"<div class="wb-appt"><span class="n">{n:02}</span><div><strong>{role}</strong><small>{scope}</small></div><span class="who">{username}</span>{status_badge}</div>"##,
            n = index + 1,
            role = role_label(role_code),
            scope = scope_label,
        );
    }
    body.push_str("</div>");
    if matches!(session.role, Role::System | Role::Security) {
        body.push_str(r##"<a class="wb-side-link" href="/console/appointments"><span>查看任命与范围</span><span aria-hidden="true">→</span></a>"##);
    } else {
        body.push_str(r##"<div class="wb-side-link"><span>当前岗位只读</span><span aria-hidden="true">·</span></div>"##);
    }
    body.push_str("</section>");

    let mfa_badge = if session.mfa_enabled {
        badge("ok", "已启用")
    } else {
        badge("muted", "未启用")
    };
    let verified = session
        .mfa_verified_at
        .as_deref()
        .map(|value| format!("{value} UTC"))
        .unwrap_or_else(|| "—".to_owned());
    let _ = write!(
        body,
        r##"<section class="card" aria-labelledby="wb-session-title"><div class="wb-side-title"><h2 id="wb-session-title">当前会话</h2>{mfa_badge}</div>
          <dl class="session-rows">
            <div class="session-row"><dt>岗位</dt><dd>{role}</dd></div>
            <div class="session-row"><dt>管理范围</dt><dd>{scope}</dd></div>
            <div class="session-row"><dt>治理模式</dt><dd>{mode}</dd></div>
            <div class="session-row"><dt>多因素认证</dt><dd class="ok">{mfa}</dd></div>
            <div class="session-row"><dt>最近验证</dt><dd>{verified}</dd></div>
          </dl>
          <div class="session-links"><a class="text-link" href="/console/mfa"><span>管理多因素认证</span><span aria-hidden="true">→</span></a><form method="post" action="/console/logout"><input type="hidden" name="csrf" value="{csrf}"><button type="submit">退出会话</button></form></div></section></div></div>"##,
        mfa = if session.mfa_enabled {
            "MFA 已启用"
        } else {
            "未启用"
        },
        role = session.role.label(),
        scope = scope_text,
        mode = mode_label(&session.mode),
        verified = escape(&verified),
    );
    let head_title = "工作台";
    let content = format!(
        r##"<div class="shell list-page">{sidebar}<div class="main-col">{topbar}
        <main id="main" class="workspace"><header class="page-head"><div class="ph-copy"><div class="overline">00&nbsp;&nbsp;/&nbsp;&nbsp;WORKSPACE</div><h1>工作台</h1><p class="page-subtitle">上午好，{user}。以下是你当前岗位需要关注的治理事项。</p></div><div class="ph-actions"><a class="btn secondary" href="/console/audit">查看审计记录</a><a class="btn btn-primary" href="/console/authorizations#grant-form"><span aria-hidden="true">＋</span><span>发起授权</span></a></div></header>{body}</main></div></div>"##,
        sidebar = sidebar(session, "/console/workbench"),
        topbar = topbar(session, head_title),
        user = escape(&session.username),
        body = body,
    );
    document(head_title, &content)
}

/* ============================== People & organisations ============================== */

fn org_subtree_count(
    organizations: &[OrgRow],
    counts: &std::collections::HashMap<String, i64>,
    id: Uuid,
) -> i64 {
    let mut total = organizations
        .iter()
        .find(|org| org.id == id)
        .and_then(|org| counts.get(&org.name))
        .copied()
        .unwrap_or(0);
    for child in organizations.iter().filter(|org| org.parent_id == Some(id)) {
        total += org_subtree_count(organizations, counts, child.id);
    }
    total
}

fn render_org_tree(
    organizations: &[OrgRow],
    counts: &std::collections::HashMap<String, i64>,
    parent: Option<Uuid>,
    depth: usize,
    known: &std::collections::HashSet<Uuid>,
    out: &mut String,
) {
    for org in org_children_known(organizations, parent, known) {
        let has_children = organizations
            .iter()
            .any(|child| child.parent_id == Some(org.id));
        let _ = write!(
            out,
            r##"<div class="org-row depth-{depth} {extra}" role="rowheader"><span class="org-name">{name}</span><span class="org-count">{count}</span></div>"##,
            depth = depth.min(4),
            extra = if depth == 0 {
                "root"
            } else if !has_children {
                "leaf"
            } else {
                ""
            },
            name = escape(&org.name),
            count = org_subtree_count(organizations, counts, org.id),
        );
        render_org_tree(organizations, counts, Some(org.id), depth + 1, known, out);
    }
}

fn org_children_known<'a>(
    organizations: &'a [OrgRow],
    parent: Option<Uuid>,
    known: &std::collections::HashSet<Uuid>,
) -> Vec<&'a OrgRow> {
    let mut children: Vec<&OrgRow> = organizations
        .iter()
        .filter(|org| {
            org.parent_id == parent
                && match parent {
                    Some(_) => true,
                    None => org.parent_id.is_none() || !known.contains(&org.id),
                }
        })
        .collect();
    if parent.is_none() {
        children = organizations
            .iter()
            .filter(|org| match org.parent_id {
                Some(pid) => !known.contains(&pid),
                None => true,
            })
            .collect();
    }
    children.sort_by(|a, b| a.name.cmp(&b.name));
    children
}

#[allow(clippy::too_many_arguments)]
pub(super) fn people(
    session: &Session,
    rows: Vec<PersonRow>,
    total: i64,
    organizations: Vec<OrgRow>,
    notice: Option<(&str, bool)>,
    pager: &Pager,
    q: Option<&str>,
    org_filter: Option<Uuid>,
    status_filter: Option<&str>,
) -> String {
    let csrf = session.csrf();
    let mut body = notice
        .map(|(text, warning)| render_notice(Some(text), warning))
        .unwrap_or_default();
    let count = rows.len();
    let mut counts: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
    for row in &rows {
        if let Some(org) = &row.organization {
            *counts.entry(org.clone()).or_insert(0) += 1;
        }
    }
    let known: std::collections::HashSet<Uuid> = organizations.iter().map(|org| org.id).collect();
    let mut org_html = String::new();
    render_org_tree(&organizations, &counts, None, 0, &known, &mut org_html);
    if org_html.is_empty() {
        org_html.push_str(
            r##"<div class="table-empty">尚未创建机构或部门。请创建组织以形成组织结构树。</div>"##,
        );
    }

    let mut person_rows = String::new();
    let mut org_dialogs = String::new();
    for row in &rows {
        let mut status_html = account_status(row.active, row.revocation_pending);
        if row.revocation_pending && !row.pending_operations.is_empty() {
            let ops = row
                .pending_operations
                .iter()
                .map(|id| format!("<code>{id}</code>"))
                .collect::<Vec<_>>()
                .join("、");
            let _ = write!(
                status_html,
                r##"<div class="sub">新访问已关闭，待确认操作：{ops}</div>"##
            );
        }
        let mut protected_labels = Vec::new();
        if row.holds_appointment {
            protected_labels.push("三员任命");
        }
        if row.is_recovery_contact {
            protected_labels.push("恢复联系人");
        }
        if row.active && protected_labels.is_empty() {
            let _ = write!(
                status_html,
                r##"<div class="sub">统一登录：{}</div>"##,
                if row.has_account {
                    "已开通"
                } else {
                    "未开通"
                }
            );
        }
        let action_html = if !protected_labels.is_empty() {
            let label = escape(&protected_labels.join(" / "));
            if row.id == session.person_id {
                format!(r##"<span class="hint">{label} · 当前登录</span>"##)
            } else {
                format!(r##"<span class="hint">{label} · 不可操作</span>"##)
            }
        } else if row.active {
            let password_label = if row.has_account {
                "重置登录口令"
            } else {
                "设置登录口令"
            };
            let mut html = format!(
                r##"<div class="row-actions"><a class="btn ghost xs" href="#person-org-{id}">调整组织</a><a class="btn ghost xs" href="#person-password-{id}">{password_label}</a>"##,
                id = row.id,
            );
            if row.id != session.person_id {
                let _ = write!(
                    html,
                    r##"<form method="post" action="/console/people/{id}/disable" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><label class="inline-confirm"><input type="checkbox" name="confirm" value="yes" required><span>确认</span></label><button class="btn outline-danger xs" type="submit">停用</button></form>"##,
                    id = row.id,
                    csrf = escape(&csrf),
                );
            } else {
                html.push_str(r##"<span class="hint">当前登录</span>"##);
            }
            html.push_str("</div>");
            let mut row_options = String::new();
            if session.scope.is_none() {
                row_options.push_str(if row.organization_id.is_none() {
                    r##"<option value="" selected>未分配</option>"##
                } else {
                    r##"<option value="">未分配</option>"##
                });
            }
            for org in &organizations {
                let selected = if row.organization_id == Some(org.id) {
                    " selected"
                } else {
                    ""
                };
                let _ = write!(
                    row_options,
                    r##"<option value="{id}"{selected}>{name}</option>"##,
                    id = org.id,
                    name = escape(&org.name),
                    selected = selected,
                );
            }
            let _ = write!(
                org_dialogs,
                r##"<dialog class="card form-card modal" id="person-org-{id}" aria-labelledby="person-org-title-{id}"><header class="card-head"><h2 id="person-org-title-{id}">调整所属组织</h2><span class="meta"><code>{username}</code></span></header><div class="card-body">
                  <form class="form-stack" method="post" action="/console/people/{id}/organization"><input type="hidden" name="csrf" value="{csrf}">
                    <div class="field"><label for="person-org-select-{id}">调整后的组织</label><select id="person-org-select-{id}" name="organization" required>{options}</select></div>
                    <p class="hint">调整后，该人员的授权判定、策略与菜单范围立即按新组织生效。</p>
                    <button class="btn btn-primary full" type="submit">保存组织</button>
                  </form>
                </div></dialog>"##,
                id = row.id,
                username = escape(&row.username),
                csrf = escape(&csrf),
                options = row_options,
            );
            let _ = write!(
                org_dialogs,
                r##"<dialog class="card form-card modal" id="person-password-{id}" aria-labelledby="person-password-title-{id}"><header class="card-head"><h2 id="person-password-title-{id}">{label}</h2><span class="meta"><code>{username}</code></span></header><div class="card-body">
                  <form class="form-stack" method="post" action="/console/people/{id}/login-password"><input type="hidden" name="csrf" value="{csrf}">
                    <div class="field"><label for="person-password-input-{id}">登录口令</label><span class="input-wrap"><input id="person-password-input-{id}" name="password" type="password" autocomplete="new-password" minlength="12" maxlength="128" placeholder="12–128 个字符" required>{toggle}</span></div>
                    <p class="hint">设置后该人员可在统一身份入口登录，首次登录时必须修改口令；其原有登录会话立即失效。</p>
                    <button class="btn btn-primary full" type="submit">{label}</button>
                  </form>
                </div></dialog>"##,
                id = row.id,
                label = password_label,
                username = escape(&row.username),
                csrf = escape(&csrf),
                toggle = password_toggle(),
            );
            html
        } else {
            r##"<span class="faint">—</span>"##.to_owned()
        };
        let _ = write!(
            person_rows,
            r##"<tr><th scope="row"><span class="person-cell"><span class="avatar" aria-hidden="true">{initial}</span><span class="who"><code>{username}</code></span></span></th><td>{organization}</td><td>{status_html}</td><td>{action_html}</td></tr>"##,
            initial = escape(&avatar_initial(&row.username)),
            username = escape(&row.username),
            organization = escape(row.organization.as_deref().unwrap_or("未分配")),
        );
    }
    if rows.is_empty() {
        person_rows.push_str(r##"<tr><td colspan="4"><div class="table-empty">当前范围内没有人员。请点击右上角「登记人员」登记。</div></td></tr>"##);
    }

    let mut org_options = String::from(r##"<option value="">未分配</option>"##);
    let mut filter_org_options = String::from(r##"<option value="">全部组织</option>"##);
    for org in &organizations {
        let selected = if org_filter == Some(org.id) {
            " selected"
        } else {
            ""
        };
        let _ = write!(
            org_options,
            r##"<option value="{id}">{name}</option>"##,
            id = org.id,
            name = escape(&org.name)
        );
        let _ = write!(
            filter_org_options,
            r##"<option value="{id}"{selected}>{name}</option>"##,
            id = org.id,
            name = escape(&org.name),
            selected = selected,
        );
    }
    let status_options = format!(
        r##"<option value="">全部状态</option><option value="active"{}>启用</option><option value="inactive"{}>已停用</option>"##,
        if status_filter == Some("active") {
            " selected"
        } else {
            ""
        },
        if status_filter == Some("inactive") {
            " selected"
        } else {
            ""
        },
    );
    let mut parent_options = String::from(r##"<option value="">集团直属（无上级）</option>"##);
    for org in &organizations {
        let _ = write!(
            parent_options,
            r##"<option value="{id}">{name}</option>"##,
            id = org.id,
            name = escape(&org.name)
        );
    }
    let bulk_ops = if session.scope.is_none() {
        r##"<section class="card side-card" aria-labelledby="people-bulk-title"><header class="card-head"><h2 id="people-bulk-title">批量操作</h2><span class="meta">系统管理员</span></header><div class="op-list"><a class="op-link" href="#import-accounts"><span>批量导入登录账号</span><span class="arrow" aria-hidden="true">→</span></a></div></section>"##
    } else {
        ""
    };
    let bulk_dialogs = if session.scope.is_none() {
        format!(
            r##"<dialog class="card form-card modal" id="import-accounts" aria-labelledby="import-accounts-title"><header class="card-head"><h2 id="import-accounts-title">批量导入登录账号</h2><span class="meta">CSV · 最多 500 行</span></header><div class="card-body">
              <p class="hint">每行格式：<code>人员标识,初始口令,所属组织</code>（所属组织可空）。初始口令留空时由系统生成，并在导入后一次性显示；所有账号首次登录都必须修改口令。</p>
              <form class="form-stack" method="post" action="/console/people/accounts/import"><input type="hidden" name="csrf" value="{csrf}">
                <div class="field"><label for="import-file">选择 CSV 文件（可选）</label><input id="import-file" type="file" accept=".csv,text/csv" data-fill-target="#import-csv"></div>
                <div class="field"><label for="import-csv">CSV 内容</label><textarea id="import-csv" name="csv" rows="8" required placeholder="username,initial_password,organization&#10;li-ming,Initial-Pass-1234,文档审计部"></textarea></div>
                <p class="hint">不存在的人员会新建；已有人员但未开通登录的会补开账号；已有账号的行会报错。任何一行有误时整批都不写入。</p>
                <button class="btn btn-primary full" type="submit">校验并导入</button>
              </form>
            </div></dialog>"##,
            csrf = escape(&csrf),
        )
    } else {
        String::new()
    };

    let _ = write!(
        body,
        r##"<div class="two-col"><div class="stack"><section class="card list-card" aria-labelledby="people-title">
          <header class="card-head"><h2 id="people-title">人员名录</h2><span class="meta">{total} 人 &nbsp;·&nbsp; 显示 {count}</span></header>
          <form class="filter-row" method="get" action="/console/people">
            <input type="search" name="q" value="{q}" placeholder="搜索姓名或人员标识" aria-label="搜索人员">
            <select name="organization" aria-label="按组织筛选">{filter_org_options}</select>
            <select name="status" aria-label="按状态筛选">{status_options}</select>
            <button class="btn ghost sm" type="submit">筛选</button>
          </form>
          <div class="table-wrap"><table class="tbl"><thead><tr><th scope="col">人员</th><th scope="col">所属组织</th><th scope="col">状态</th><th scope="col">操作</th></tr></thead><tbody>{person_rows}</tbody></table></div>
          {pager}
        </section></div>
        <div class="stack">
          <section class="card" aria-labelledby="org-tree-title"><header class="card-head"><h2 id="org-tree-title">组织结构</h2><span class="meta">{org_count} 个组织</span></header><div class="org-tree">{org_html}</div><div class="card-foot-link"><a class="text-link" href="#create-org">＋ 新建组织</a><span class="hint">编辑结构 →</span></div></section>
          {bulk_ops}
        </div></div>
        {org_dialogs}{bulk_dialogs}
        <dialog class="card form-card modal" id="register-person" aria-labelledby="register-title"><header class="card-head"><h2 id="register-title">登记人员</h2><span class="badge ok plain">登录口令选填</span></header><div class="card-body">
          <form class="form-stack" method="post" action="/console/people"><input type="hidden" name="csrf" value="{csrf}">
            <div class="field"><label for="person-username">人员标识</label><input id="person-username" name="username" required maxlength="100" pattern="[a-z0-9_.\-]+" autocomplete="off" placeholder="例如 li-ming"></div>
            <p class="hint">小写字母、数字、点、连字符或下划线。</p>
            <div class="field"><label for="person-org">所属组织</label><select id="person-org" name="organization">{org_options}</select></div>
            <div class="field"><label for="person-initial-password">初始登录口令（选填）</label><span class="input-wrap"><input id="person-initial-password" name="password" type="password" autocomplete="new-password" minlength="12" maxlength="128" placeholder="留空则暂不开通统一登录">{password_toggle}</span></div>
            <p class="hint">填写后即可通过统一身份入口登录，首次登录时必须修改初始口令。</p>
            <button class="btn btn-primary full" type="submit" aria-label="登记">登记人员</button>
          </form>
        </div></dialog>
        <dialog class="card form-card modal" id="create-org" aria-labelledby="create-org-title"><header class="card-head"><h2 id="create-org-title">创建组织</h2><span class="meta">上级可留空</span></header><div class="card-body">
          <form class="form-stack" method="post" action="/console/organizations"><input type="hidden" name="csrf" value="{csrf}">
            <div class="field"><label for="org-name">组织名称</label><input id="org-name" name="name" required maxlength="160" placeholder="例如 华东分公司"></div>
            <div class="field"><label for="org-parent">上级组织</label><select id="org-parent" name="parent_id">{parent_options}</select></div>
            <button class="btn btn-primary full" type="submit">创建组织</button>
          </form>
        </div></dialog>"##,
        total = total,
        count = count,
        org_options = org_options,
        filter_org_options = filter_org_options,
        status_options = status_options,
        q = escape(q.unwrap_or("")),
        parent_options = parent_options,
        person_rows = person_rows,
        org_dialogs = org_dialogs,
        bulk_ops = bulk_ops,
        bulk_dialogs = bulk_dialogs,
        pager = pager_html(pager),
        org_html = org_html,
        org_count = organizations.len(),
        csrf = escape(&csrf),
        password_toggle = password_toggle(),
    );

    shell(
        session,
        true,
        "/console/people",
        "01 / DIRECTORY",
        "人员与组织",
        "维护组织树、人员身份与账号状态。停用人员会立即关闭其全部岗位会话。",
        r##"<a class="btn secondary" href="#create-org">创建组织</a><a class="btn btn-primary" href="#register-person">登记人员</a>"##,
        &body,
    )
}

pub(super) fn people_import_result(session: &Session, rows: &[ImportedAccount]) -> String {
    let mut table_rows = String::new();
    let mut secret_lines = String::new();
    for row in rows {
        let organization = match (&row.organization, row.created_person) {
            (Some(name), _) => escape(name),
            (None, true) => "未分配".to_owned(),
            (None, false) => "未变更".to_owned(),
        };
        let origin = match (row.created_person, row.generated) {
            (true, true) => "新建人员 · 系统生成口令",
            (true, false) => "新建人员 · 导入口令",
            (false, true) => "已有人员 · 系统生成口令",
            (false, false) => "已有人员 · 导入口令",
        };
        let _ = writeln!(secret_lines, "{},{}", row.username, row.password);
        let _ = write!(
            table_rows,
            r##"<tr><th scope="row"><code class="code-inline">{username}</code></th><td><code class="code-inline">{password}</code></td><td>{organization}</td><td>{origin}</td></tr>"##,
            username = escape(&row.username),
            password = escape(&row.password),
            organization = organization,
            origin = escape(origin),
        );
    }
    let body = format!(
        r##"<div class="two-col"><div class="stack"><section class="card list-card" aria-labelledby="import-result-title">
          <header class="card-head"><h2 id="import-result-title">登录账号已导入</h2><span class="meta">{count} 个账号 &nbsp;·&nbsp; 仅显示一次</span></header>
          <div class="card-body">
            <div class="banner banner-danger"><strong>初始口令仅显示一次</strong><span>离开或刷新后无法再次查看，请立即保存并通过安全渠道分发给对应人员；首次登录时必须修改口令。</span></div>
            <div class="actions"><button class="btn secondary" type="button" data-copy="#import-credentials">复制全部（人员标识,初始口令）</button><a class="btn ghost" href="/console/people">返回人员与组织</a></div>
            <pre id="import-credentials" hidden>{secrets}</pre>
            <div class="table-wrap"><table class="tbl"><thead><tr><th scope="col">人员标识</th><th scope="col">初始口令</th><th scope="col">所属组织</th><th scope="col">来源</th></tr></thead><tbody>{table_rows}</tbody></table></div>
          </div>
        </section></div>
        <div class="stack"><section class="card side-card" aria-labelledby="import-next-title"><header class="card-head"><h2 id="import-next-title">接下来</h2></header><div class="inline-steps">
          <div class="inline-step"><span class="n">01</span><div><strong>分发初始口令</strong><p>通过安全渠道交给对应人员，不要发到公共群或写入公开文档。</p></div></div>
          <div class="inline-step"><span class="n">02</span><div><strong>首次登录改口令</strong><p>人员从应用跳转到统一身份入口，登录后先设置新口令，再继续回跳应用。</p></div></div>
          <div class="inline-step"><span class="n">03</span><div><strong>自动建立绑定</strong><p>统一登录换取身份后，平台自动建立 <code>sso:&lt;person_id&gt;</code> 绑定，无需逐人绑定。</p></div></div>
        </div></section>
        <div class="callout sand"><strong>口令只显示这一次</strong><p>平台只保存口令摘要；离开此页面后无法再次查看初始口令。</p></div></div></div>"##,
        count = rows.len(),
        secrets = escape(&secret_lines),
        table_rows = table_rows,
    );
    shell(
        session,
        false,
        "/console/people",
        "03 / PEOPLE",
        "批量导入登录账号",
        "已创建登录账号并标记首次登录必须修改口令。",
        "",
        &body,
    )
}

pub(super) fn people_import_failed(session: &Session, errors: &[String]) -> String {
    let mut items = String::new();
    for error in errors {
        let _ = write!(items, r##"<li>{}</li>"##, escape(error));
    }
    let body = format!(
        r##"<div class="two-col"><div class="stack"><section class="card" aria-labelledby="import-failed-title">
          <header class="card-head"><h2 id="import-failed-title">批量导入未完成</h2><span class="meta">{count} 处问题</span></header>
          <div class="card-body">
            <p class="lead">所有行都通过校验后才会写入；本次没有创建任何人员或登录账号。</p>
            <ul class="import-errors">{items}</ul>
            <div class="actions"><a class="btn btn-primary" href="/console/people#import-accounts">返回修改并重新导入</a></div>
          </div>
        </section></div>
        <div class="stack"><section class="card side-card" aria-labelledby="import-help-title"><header class="card-head"><h2 id="import-help-title">导入格式</h2></header><div class="inline-steps">
          <div class="inline-step"><span class="n">01</span><div><strong>每行三列</strong><p><code>人员标识,初始口令,所属组织</code>；所属组织可留空。</p></div></div>
          <div class="inline-step"><span class="n">02</span><div><strong>初始口令</strong><p>留空则由系统生成 16 位随机口令；填写时长度须为 12–128 个字符。</p></div></div>
          <div class="inline-step"><span class="n">03</span><div><strong>已有账号</strong><p>已有登录账号的人员请回到人员名录使用「重置登录口令」单独修改，避免批量覆盖。</p></div></div>
        </div></section></div></div>"##,
        count = errors.len(),
        items = items,
    );
    shell(
        session,
        false,
        "/console/people",
        "03 / PEOPLE",
        "批量导入登录账号",
        "CSV 校验未通过，未写入任何数据。",
        "",
        &body,
    )
}

/* ============================== Identity sources ============================== */

pub(super) fn identity_sources(
    session: &Session,
    sources: Vec<SourceRow>,
    bindings: Vec<ExternalBindingRow>,
    people: Vec<(Uuid, String)>,
    notice: Option<&str>,
    pager: &Pager,
) -> String {
    let csrf = session.csrf();
    let mut body = render_notice(notice, false);
    let mut source_cards = String::new();
    let mut source_binding_counts: std::collections::HashMap<String, i64> =
        std::collections::HashMap::new();
    for binding in &bindings {
        *source_binding_counts
            .entry(binding.source_id.clone())
            .or_insert(0) += 1;
    }
    for source in &sources {
        let initial: String = source
            .id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(2)
            .collect::<String>()
            .to_uppercase();
        let actions = if session.role == Role::System && source.active {
            format!(
                r##"<div class="source-actions"><form method="post" action="/console/identity-sources/{id}/rotate-token" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><label class="inline-confirm"><input type="checkbox" name="confirm" value="yes" required><span>确认</span></label><button class="btn secondary xs" type="submit">轮换</button></form><form method="post" action="/console/identity-sources/{id}/disable" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><label class="inline-confirm"><input type="checkbox" name="confirm" value="yes" required><span>确认</span></label><button class="btn outline-danger xs" type="submit">停用</button></form></div>"##,
                id = escape(&source.id),
            )
        } else {
            r##"<span class="link-arrow" aria-hidden="true"><span>→</span></span>"##.to_owned()
        };
        let _ = write!(
            source_cards,
            r##"<article class="card source-card"><div class="source-head"><span class="source-mark {mark_class}">{initial}</span><div class="source-title"><h3>{id}</h3><p>{name}{scim}</p></div>{status}</div><div class="source-metric"><strong>{identities}</strong><span>已绑定身份</span><span class="meta">SCIM 2.0</span></div><div class="source-foot"><span class="sync {sync_off}">{sync_text}</span>{actions}</div></article>"##,
            mark_class = if source.active { "" } else { "off" },
            initial = escape(&initial),
            id = escape(&source.id),
            name = escape(&source.name),
            scim = if source.active {
                " · SCIM 2.0"
            } else {
                " · 已停用"
            },
            status = if source.active {
                badge("ok", "启用")
            } else {
                badge("muted", "已停用")
            },
            identities = source.identities,
            sync_off = if source.active { "" } else { " off" },
            sync_text = if source.active {
                "同步正常"
            } else {
                "同步已停止"
            },
        );
    }
    let _ = write!(
        body,
        r##"<div class="source-grid">{}</div>"##,
        if source_cards.is_empty() {
            r##"<article class="card"><div class="table-empty">当前没有外部身份源。{}</div></article>"##.replace(
                "{}",
                if session.role == Role::System {
                    "请点击右上角「登记身份源」登记首个身份源并签发同步凭据。"
                } else {
                    ""
                }
            )
        } else {
            source_cards
        }
    );

    let mut binding_rows = String::new();
    for binding in &bindings {
        let _ = write!(
            binding_rows,
            r##"<tr><td><span class="strong">{source}</span></td><th scope="row"><code class="code-inline">{subject}</code></th><td><span class="person-cell"><span class="avatar sm" aria-hidden="true">{initial}</span><span class="who"><code>{username}</code></span></span></td><td>{status}</td><td>{action}</td></tr>"##,
            source = escape(&binding.source_id),
            subject = escape(&binding.subject),
            initial = escape(&avatar_initial(&binding.username)),
            username = escape(&binding.username),
            status = badge("ok", "已绑定"),
            action = if session.role == Role::System {
                r##"<a class="text-link" href="#rebind"><span>重新绑定</span><span aria-hidden="true">→</span></a>"##
            } else {
                r##"<span class="faint">—</span>"##
            },
        );
    }
    if bindings.is_empty() {
        binding_rows.push_str(r##"<tr><td colspan="5"><div class="table-empty">当前没有外部身份绑定。身份源同步或统一登录后会出现在这里。</div></td></tr>"##);
    }

    let active_sources = sources.iter().filter(|source| source.active).count();
    let total_sources = sources.len();
    let rate = active_sources
        .saturating_mul(100)
        .checked_div(total_sources)
        .unwrap_or(0);
    let max_bind = source_binding_counts
        .values()
        .copied()
        .max()
        .unwrap_or(1)
        .max(1);
    let mut spark = String::new();
    for source in &sources {
        let count = source_binding_counts.get(&source.id).copied().unwrap_or(0);
        let bucket = if count == 0 {
            1
        } else {
            ((count * 6 + max_bind - 1) / max_bind).clamp(1, 6)
        };
        let _ = write!(
            spark,
            r##"<span class="spark-bar l{bucket}{alert}" title="{id}：{count} 个绑定身份"></span>"##,
            bucket = bucket,
            alert = if !source.active { " alert" } else { "" },
            id = escape(&source.id),
            count = count,
        );
    }
    if spark.is_empty() {
        spark.push_str(r##"<span class="spark-bar l1"></span>"##);
    }

    // Right forms for system role
    let mut right_forms = String::new();
    if session.role == Role::System {
        let mut app_opts = String::new();
        let mut person_opts = String::from(r##"<option value="">请选择人员</option>"##);
        for (person_id, username) in &people {
            let _ = write!(
                person_opts,
                r##"<option value="{id}">{name}</option>"##,
                id = person_id,
                name = escape(username)
            );
        }
        for source in &sources {
            let _ = write!(
                app_opts,
                r##"<option value="{id}">{name}</option>"##,
                id = escape(&source.id),
                name = escape(&source.name)
            );
        }
        let _ = write!(
            right_forms,
            r##"<dialog class="card form-card modal" id="create-source" aria-labelledby="create-source-title"><header class="card-head"><h2 id="create-source-title">登记外部身份源</h2></header><div class="card-body">
              <p class="hint">身份源用一次性签发的同步凭据调用 <code>POST /v1/identity-sources/&lt;id&gt;/sync</code> 推送人员；已绑定的主体不会重复创建，主体冲突需重新绑定。</p>
              <form class="form-stack" method="post" action="/console/identity-sources"><input type="hidden" name="csrf" value="{csrf}">
                <div class="field"><label for="source-id">标识</label><input id="source-id" name="id" maxlength="100" placeholder="例如 hr-ldap" required></div>
                <div class="field"><label for="source-name">名称</label><input id="source-name" name="name" maxlength="100" required></div>
                <button class="btn btn-primary full" type="submit">创建并签发凭据</button>
              </form></div></dialog>
            <dialog class="card form-card modal" id="rebind" aria-labelledby="rebind-title"><header class="card-head"><h2 id="rebind-title">重新绑定外部身份</h2></header><div class="card-body">
              <form class="form-stack" method="post" action="/console/external-identities/rebind"><input type="hidden" name="csrf" value="{csrf}">
                <div class="field"><label for="rebind-source">身份源</label><input id="rebind-source" name="source_id" maxlength="100" required></div>
                <div class="field"><label for="rebind-subject">主体</label><input id="rebind-subject" name="subject" maxlength="250" required></div>
                <div class="field"><label for="rebind-person">目标人员</label><select id="rebind-person" name="person_id" required><option value="">请选择人员</option>{person_opts}</select></div>
                <button class="btn btn-primary full" type="submit">重新绑定</button>
              </form></div></dialog>
            <dialog class="card form-card modal" id="merge" aria-labelledby="merge-title"><header class="card-head"><h2 id="merge-title">合并人员</h2></header><div class="card-body">
              <p class="hint">把原人员的外部身份与应用身份绑定迁移到目标人员，并停用原人员。</p>
              <form class="form-stack" method="post" action="/console/people/merge"><input type="hidden" name="csrf" value="{csrf}">
                <div class="field"><label for="merge-from">原人员</label><select id="merge-from" name="from_person_id" required><option value="">请选择人员</option>{person_opts}</select></div>
                <div class="field"><label for="merge-into">目标人员</label><select id="merge-into" name="into_person_id" required><option value="">请选择人员</option>{person_opts}</select></div>
                <div class="field"><label for="merge-confirm">输入原人员标识确认</label><input id="merge-confirm" name="confirm" required maxlength="100" autocomplete="off" placeholder="再次输入原人员标识"></div>
                <button class="btn outline-danger full" type="submit">合并</button>
              </form></div></dialog>"##,
            csrf = escape(&csrf),
            person_opts = if people.is_empty() {
                r##"<option value="">暂无可用人员</option>"##.to_owned()
            } else {
                person_opts.clone()
            },
        );
        let _ = &app_opts;
    }
    let _ = write!(
        body,
        r##"<div class="two-col"><div class="stack"><section class="card list-card" aria-labelledby="bindings-title"><header class="card-head"><h2 id="bindings-title">外部身份绑定</h2><span class="meta">{bindings} 条 &nbsp;·&nbsp; 显示 {shown}</span></header><div class="table-wrap"><table class="tbl"><thead><tr><th scope="col">身份源</th><th scope="col">外部主体 / SUBJECT</th><th scope="col">平台人员</th><th scope="col">状态 / 操作</th><th scope="col"></th></tr></thead><tbody>{binding_rows}</tbody></table></div>{pager}</section></div>
        <div class="stack">
          <section class="card side-card" aria-labelledby="health-title"><header class="card-head"><h2 id="health-title">同步健康</h2><span class="meta">当前状态</span></header><div class="health-metric"><strong>{rate}%</strong><span>身份源可用率</span></div><progress class="progress" max="{total}" value="{active}">{rate}%</progress><div class="spark">{spark}</div><div class="mini-list">{mini}</div><p class="side-note">同步凭据仅保存摘要；停用的身份源会立即拒绝后续同步。</p></section>
          <section class="card side-card" aria-labelledby="ops-title"><header class="card-head"><h2 id="ops-title">身份操作</h2><span class="meta">点击打开办理弹窗</span></header><div class="op-list"><a class="op-link" href="#rebind"><span>重新绑定外部身份</span><span class="hint">把冲突主体指向正确人员</span><span class="arrow" aria-hidden="true">→</span></a><a class="op-link" href="#merge"><span>合并重复人员</span><span class="hint">迁移绑定并停用原人员</span><span class="arrow" aria-hidden="true">→</span></a><a class="op-link" href="#create-source"><span>登记身份源并签发凭据</span><span class="hint">一次性交付同步凭据</span><span class="arrow" aria-hidden="true">→</span></a></div></section>
          <div class="callout sand"><strong>需要人工确认</strong><p>主体冲突不会自动合并。请核对主体与平台人员的对应关系，再重新绑定。冲突处理会写入审计记录。</p></div>
        </div></div>{right_forms}"##,
        bindings = bindings.len(),
        shown = bindings.len(),
        binding_rows = binding_rows,
        pager = pager_html(pager),
        rate = rate,
        total = total_sources.max(1),
        active = active_sources,
        spark = spark,
        mini = {
            let mut rows = String::new();
            for source in &sources {
                let count = source_binding_counts.get(&source.id).copied().unwrap_or(0);
                let _ = write!(
                    rows,
                    r##"<div class="mini-row"><div class="mini-main"><strong>{name}</strong><small>{id} · {state}</small></div><span class="mini-count">{count}<small>人</small></span></div>"##,
                    name = escape(&source.name),
                    id = escape(&source.id),
                    state = if source.active { "启用" } else { "已停用" },
                    count = count,
                );
            }
            rows
        },
        right_forms = right_forms,
    );

    shell(
        session,
        true,
        "/console/identity-sources",
        "02 / IDENTITY FABRIC",
        "身份源",
        "接入 HR、目录与 SCIM 同步，保持外部主体与平台人员的唯一映射。",
        if session.role == Role::System {
            r##"<a class="btn btn-primary" href="#create-source">登记身份源</a>"##
        } else {
            ""
        },
        &body,
    )
}

pub(super) fn identity_source_token(
    session: &Session,
    source_id: Option<&str>,
    token: &str,
    notice: Option<&str>,
) -> String {
    let source = source_id.unwrap_or("身份源");
    let csrf = session.csrf();
    let _ = csrf;
    let mut body = render_notice(notice, false);
    let _ = write!(
        body,
        r##"<div class="two-col"><div class="stack"><section class="card" aria-labelledby="sync-title"><header class="card-head"><div class="card-head-stack"><div class="overline">02 / IDENTITY FABRIC</div><h2 id="sync-title">{source} 已登记</h2></div></header><div class="card-body">
          <div class="banner banner-danger"><strong>仅显示一次</strong><span>刷新或离开后无法再次查看，服务端只保存同步凭据的摘要。</span></div>
          <h1 style-placeholder></h1>
          <p class="hint">身份源系统使用该凭据调用同步与 SCIM 接口。</p>
          <dl class="meta-grid three" style-placeholder></dl>
          <p class="field-label">同步凭据（Bearer Token）</p>
          <div class="secret-panel"><div class="secret-value"><span>仅显示一次，请交给身份源系统妥善保存</span><code>{token}</code></div><button class="btn-on-dark" type="button" data-copy=".secret-value code">复制凭据</button></div>
          <dl class="ledger">
            <div><dt>接口地址</dt><dd><code class="code-inline">POST /v1/identity-sources/{source}/sync</code></dd></div>
            <div><dt>SCIM 2.0</dt><dd><code class="code-inline">/scim/v2</code></dd></div>
          </dl>
          <p class="hint" style-placeholder>同步凭据用于识别身份源；请勿在浏览器或日志中明文保存。</p>
          <div class="actions"><a class="btn btn-primary" href="/console/identity-sources"><span>我已保存，返回身份源列表</span><span aria-hidden="true">→</span></a></div>
        </div></section></div>
        <div class="stack"><section class="card side-card" aria-labelledby="sync-rules-title"><header class="card-head"><h2 id="sync-rules-title">同步约定</h2></header><div class="check-panel"><div class="check-row"><span class="check-mark" aria-hidden="true">✓</span><div><strong>推送人员</strong><small>POST /sync，单次上限 200 条。</small></div></div><div class="check-row"><span class="check-mark" aria-hidden="true">✓</span><div><strong>主体匹配</strong><small>未绑定时按用户名复用或创建人员。</small></div></div><div class="check-row"><span class="check-mark warn" aria-hidden="true">!</span><div><strong>冲突处理</strong><small>主体冲突不会自动合并，需在控制台重新绑定。</small></div></div><div class="check-row"><span class="check-mark" aria-hidden="true">✓</span><div><strong>SCIM 2.0</strong><small>支持 Users 与 Groups；群组成员必须来自同一身份源。</small></div></div></div></section></div></div>"##,
        source = escape(source),
        token = escape(token),
    );
    let body = body
        .replace(r##"<h1 style-placeholder></h1>"##, "")
        .replace(r##"<dl class="meta-grid three" style-placeholder></dl>"##, "")
        .replace(
            r##"<p class="hint" style-placeholder>同步凭据用于识别身份源；请勿在浏览器或日志中明文保存。</p>"##,
            "",
        );
    shell(
        session,
        false,
        "/console/identity-sources",
        "02 / IDENTITY FABRIC",
        "身份源同步凭据",
        &format!("{source} 已登记。同步凭据只显示一次，请交给身份源系统妥善保存。"),
        "",
        &body,
    )
}

/* ============================== Applications ============================== */

fn app_redirect_forms(
    app: &AppRow,
    csrf: &str,
    organizations: &[(Uuid, String)],
) -> (String, String) {
    let _ = organizations;
    let mut redirects = String::new();
    for uri in &app.redirects {
        let _ = write!(
            redirects,
            r##"<div class="redirect-row"><code>{uri}</code><form method="post" action="/console/applications/redirects/remove" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="application_id" value="{app}"><input type="hidden" name="uri" value="{uri}"><button class="row-danger-btn" type="submit">移除</button></form></div>"##,
            uri = escape(uri),
            app = escape(&app.id),
        );
    }
    if redirects.is_empty() {
        redirects.push_str(r##"<span class="hint">未登记统一登录回调地址</span>"##);
    }
    let mut services = String::new();
    for action in &app.service_actions {
        let _ = write!(
            services,
            r##"<span class="tag ok">{action}<form method="post" action="/console/applications/service-actions/revoke" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="application_id" value="{app}"><input type="hidden" name="action" value="{action}"><button class="row-danger-btn" type="submit" aria-label="收回 {action}"> ×</button></form></span>"##,
            action = escape(action),
            app = escape(&app.id),
        );
    }
    if services.is_empty() {
        services.push_str(r##"<span class="hint">未授予服务身份动作</span>"##);
    }
    (redirects, services)
}

pub(super) fn applications(
    session: &Session,
    apps: Vec<AppRow>,
    bindings: Vec<BindingRow>,
    people: Vec<(Uuid, String)>,
    notice: Option<&str>,
    pager: &Pager,
) -> String {
    let csrf = session.csrf();
    let mut body = render_notice(notice, false);
    let active_count = apps.iter().filter(|app| app.active).count();
    let mut app_list = String::new();
    for (index, app) in apps.iter().enumerate() {
        let initial: String = app
            .id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(2)
            .collect::<String>()
            .to_uppercase();
        let (redirects, services) = app_redirect_forms(app, &csrf, &[]);
        let mut status_note = String::new();
        if app.revocation_pending && !app.pending_operations.is_empty() {
            let ops = app
                .pending_operations
                .iter()
                .map(|id| format!("<code>{id}</code>"))
                .collect::<Vec<_>>()
                .join("、");
            let _ = write!(
                status_note,
                r##"<div class="sub">新访问已关闭，待确认操作：{ops}</div>"##
            );
        }
        let actions = if app.active {
            format!(
                r##"<form method="post" action="/console/applications/{id}/rotate" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><label class="inline-confirm"><input type="checkbox" name="confirm" value="yes" required><span>确认</span></label><button class="btn secondary sm" type="submit">轮换凭据</button></form><form method="post" action="/console/applications/{id}/disable" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><label class="inline-confirm"><input type="checkbox" name="confirm" value="yes" required><span>确认</span></label><button class="btn outline-danger sm" type="submit">停用</button></form>"##,
                id = encode_query(&app.id),
            )
        } else {
            format!(
                r##"<form method="post" action="/console/applications/{id}/enable" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><button class="btn secondary sm" type="submit">启用</button></form>"##,
                id = encode_query(&app.id),
            )
        };
        let _ = write!(
            app_list,
            r##"<details class="app-item"{open}><summary><span class="app-mark {mark_class}" aria-hidden="true">{initial}</span><span class="app-main"><strong>{id}</strong><small>{issuer}</small></span>{status}<span class="app-toggle"><span class="open-label">收起 ↑</span><span class="closed-label">查看 →</span></span></summary>
              <div class="app-body">
                <dl class="meta-grid">
                  <div><dt>签发方（Issuer）</dt><dd><code class="code-inline">{issuer}</code></dd></div>
                  <div><dt>应用状态</dt><dd>{state_text}</dd></div>
                </dl>
                {status_note}
                <div class="meta-grid three">
                  <div style-placeholder><dt>统一登录回调</dt><dd>{redirects}</dd></div>
                  <div><dt>服务身份动作</dt><dd class="chips">{services}</dd></div>
                  <div><dt>应用身份绑定</dt><dd class="hint">共 {bindings} 条绑定</dd></div>
                </div>
                <div class="app-actions">{actions}</div>
              </div></details>"##,
            open = if index == 0 && app.active {
                " open"
            } else {
                ""
            },
            mark_class = if app.active { "" } else { "off" },
            initial = escape(&initial),
            id = escape(&app.id),
            issuer = escape(&app.issuer),
            status = if app.active {
                badge("ok", "启用")
            } else {
                badge("muted", "已停用")
            },
            state_text = if app.active {
                "正常接收鉴权"
            } else {
                "已停止接入"
            },
            redirects = redirects,
            services = services,
            bindings = bindings
                .iter()
                .filter(|b| b.application_id == app.id)
                .count(),
        );
    }
    if apps.is_empty() {
        app_list.push_str(r##"<div class="table-empty">尚未登记接入应用。请点击右上角「登记应用」登记首个应用并签发一次性凭据。</div>"##);
    }
    app_list = app_list.replace(" style-placeholder", "");

    let mut binding_rows = String::new();
    for binding in &bindings {
        let _ = write!(
            binding_rows,
            r##"<tr><td><span class="strong">{app}</span></td><th scope="row"><code class="code-inline">{subject}</code></th><td><span class="person-cell"><span class="avatar sm" aria-hidden="true">{initial}</span><span class="who"><code>{username}</code></span></span></td><td>{status}</td></tr>"##,
            app = escape(&binding.application_id),
            subject = escape(&binding.subject),
            initial = escape(&avatar_initial(&binding.username)),
            username = escape(&binding.username),
            status = account_status(binding.person_active, false),
        );
    }
    if bindings.is_empty() {
        binding_rows.push_str(r##"<tr><td colspan="4"><div class="table-empty">尚未建立应用外部主体与平台人员的映射。</div></td></tr>"##);
    }

    let mut app_options = String::from(r##"<option value="">请选择有效应用</option>"##);
    for app in apps.iter().filter(|app| app.active) {
        let _ = write!(
            app_options,
            r##"<option value="{id}">{id}</option>"##,
            id = escape(&app.id)
        );
    }
    let mut person_options = String::from(r##"<option value="">请选择有效人员</option>"##);
    for (person_id, username) in &people {
        let _ = write!(
            person_options,
            r##"<option value="{id}">{name}</option>"##,
            id = person_id,
            name = escape(username)
        );
    }

    // Checklist for first app
    let (check_app_id, check_html) = if let Some(app) = apps.first() {
        let redirect_ok = !app.redirects.is_empty();
        let service_ok = !app.service_actions.is_empty();
        let redirect_badge = if redirect_ok {
            "check-mark"
        } else {
            "check-mark warn"
        };
        let service_badge = if service_ok {
            "check-mark"
        } else {
            "check-mark warn"
        };
        (
            app.id.clone(),
            format!(
                r##"<div class="checklist">
                  <div class="check-row"><span class="check-mark" aria-hidden="true">✓</span><div><strong>应用标识与签发方已登记</strong><small>{issuer}</small></div></div>
                  <div class="check-row"><span class="{redirect_badge}" aria-hidden="true">{redirect_mark}</span><div><strong>统一登录回调</strong><small>{redirect_text}</small></div></div>
                  <div class="check-row"><span class="{service_badge}" aria-hidden="true">{service_mark}</span><div><strong>服务身份范围</strong><small>{service_text}</small></div></div>
                  <div class="check-row"><span class="{state_badge}" aria-hidden="true">{state_mark}</span><div><strong>应用当前状态</strong><small>{state_text}</small></div></div>
                </div>
                <div class="checklist-foot"><span class="meta">接入检查</span><div class="bar"><span></span></div></div>"##,
                issuer = escape(&app.issuer),
                redirect_badge = redirect_badge,
                redirect_mark = if redirect_ok { "✓" } else { "!" },
                redirect_text = if redirect_ok {
                    format!("{} 个回调地址已登记", app.redirects.len())
                } else {
                    "尚未登记统一登录回调地址".to_owned()
                },
                service_badge = service_badge,
                service_mark = if service_ok { "✓" } else { "!" },
                service_text = if service_ok {
                    format!("已授予 {} 个服务身份动作", app.service_actions.len())
                } else {
                    "尚未授予服务身份动作".to_owned()
                },
                state_badge = if app.active {
                    "check-mark"
                } else {
                    "check-mark warn"
                },
                state_mark = if app.active { "✓" } else { "!" },
                state_text = if app.active {
                    "正常接收鉴权请求".to_owned()
                } else {
                    "应用已停用".to_owned()
                },
            ),
        )
    } else {
        (
            "—".to_owned(),
            r##"<div class="table-empty">登记首个应用后，这里会显示接入检查项。</div>"##.to_owned(),
        )
    };

    let _ = write!(
        body,
        r##"<div class="two-col"><div class="stack">
          <section class="card list-card" aria-labelledby="apps-title"><header class="card-head"><h2 id="apps-title">已登记应用</h2><span class="meta">{total} 个应用 &nbsp;·&nbsp; {active} 个启用</span></header><div class="list-scroll app-list">{app_list}</div></section>
          <section class="card list-card" aria-labelledby="bindings-title"><header class="card-head"><h2 id="bindings-title">应用身份绑定</h2><span class="meta">{bindings} 条绑定</span></header><div class="table-wrap"><table class="tbl"><thead><tr><th scope="col">应用</th><th scope="col">外部主体</th><th scope="col">平台人员</th><th scope="col">状态</th></tr></thead><tbody>{binding_rows}</tbody></table></div>{pager}</section>
        </div><div class="stack">
          <section class="card side-card" aria-labelledby="checklist-title"><header class="card-head"><h2 id="checklist-title">接入检查清单</h2><span class="meta">{check_app_id}</span></header>{check_html}</section>
          <section class="card side-card" aria-labelledby="app-ops-title"><header class="card-head"><h2 id="app-ops-title">接入操作</h2><span class="meta">点击打开办理弹窗</span></header><div class="op-list"><a class="op-link" href="#register-app"><span>登记应用</span><span class="arrow" aria-hidden="true">→</span></a><a class="op-link" href="#bind-identity"><span>绑定应用身份</span><span class="arrow" aria-hidden="true">→</span></a><a class="op-link" href="#sso-redirect"><span>登记统一登录回调</span><span class="arrow" aria-hidden="true">→</span></a><a class="op-link" href="#service-action"><span>授予服务身份动作</span><span class="arrow" aria-hidden="true">→</span></a><a class="op-link" href="#rotate-key"><span>轮换应用签名公钥</span><span class="arrow" aria-hidden="true">→</span></a></div></section>
        </div></div>{forms}"##,
        total = apps.len(),
        active = active_count,
        app_list = app_list,
        bindings = bindings.len(),
        binding_rows = binding_rows,
        pager = pager_html(pager),
        check_app_id = escape(&check_app_id),
        check_html = check_html,
        forms = {
            let mut forms = String::new();
            if session.role == Role::System {
                let _ = write!(
                    forms,
                    r##"<dialog class="card form-card modal" id="register-app" aria-labelledby="register-title"><header class="card-head"><h2 id="register-title">登记应用</h2></header><div class="card-body">
                      <form class="form-stack" method="post" action="/console/applications"><input type="hidden" name="csrf" value="{csrf}">
                        <div class="field"><label for="reg-app-id">应用标识</label><input id="reg-app-id" name="id" required maxlength="100" pattern="[a-z0-9_.\-]+" placeholder="例如 courtier"></div>
                        <div class="field"><label for="reg-issuer">签发方（Issuer）</label><input id="reg-issuer" name="issuer" required maxlength="250" placeholder="例如 courtier-backend"></div>
                        <div class="field"><label for="reg-key">Ed25519 签名公钥</label><input id="reg-key" name="signing_public_key" required maxlength="100" placeholder="32 字节原始公钥的 base64url 编码"></div>
                        <p class="hint">用于校验该应用后端签发的短时 <code>X-Triad-Identity</code> 断言。</p>
                        <button class="btn btn-primary full" type="submit">登记并签发凭据</button>
                      </form></div></dialog>
                    <dialog class="card form-card modal" id="bind-identity" aria-labelledby="bind-title"><header class="card-head"><h2 id="bind-title">绑定应用身份</h2></header><div class="card-body">
                      <form class="form-stack" method="post" action="/console/identities"><input type="hidden" name="csrf" value="{csrf}">
                        <div class="field"><label for="bind-app">所属应用</label><select id="bind-app" name="application_id" required>{app_options}</select></div>
                        <div class="field"><label for="bind-subject">外部主体标识（Subject）</label><input id="bind-subject" name="subject" required maxlength="250" placeholder="例如 usr_01..."></div>
                        <div class="field"><label for="bind-person">对应平台人员</label><select id="bind-person" name="person_id" required>{person_options}</select></div>
                        <button class="btn btn-primary full" type="submit">绑定身份</button>
                      </form></div></dialog>
                    <dialog class="card form-card modal" id="sso-redirect" aria-labelledby="redirect-title"><header class="card-head"><h2 id="redirect-title">登记统一登录回调地址</h2></header><div class="card-body">
                      <p class="hint">应用把用户跳转到 <code>/console/sso/authorize</code>，平台回跳时带上一次性授权码；应用后端再用凭据换取人员身份。</p>
                      <form class="form-stack" method="post" action="/console/applications/redirects"><input type="hidden" name="csrf" value="{csrf}">
                        <div class="field"><label for="redirect-app">所属应用</label><select id="redirect-app" name="application_id" required>{app_options}</select></div>
                        <div class="field"><label for="redirect-uri">回调地址</label><input id="redirect-uri" name="uri" required maxlength="250" placeholder="https://app.example.com/sso/callback"></div>
                        <button class="btn btn-primary full" type="submit">登记回调地址</button>
                      </form></div></dialog>
                    <dialog class="card form-card modal" id="service-action" aria-labelledby="service-action-title"><header class="card-head"><h2 id="service-action-title">授予服务身份动作范围</h2></header><div class="card-body">
                      <p class="hint">服务身份（无人员主体）只能调用这里授予的动作，判定时只适用主体为“服务身份”或“全部人员”的策略规则。</p>
                      <form class="form-stack" method="post" action="/console/applications/service-actions"><input type="hidden" name="csrf" value="{csrf}">
                        <div class="field"><label for="service-app">所属应用</label><select id="service-app" name="application_id" required>{app_options}</select></div>
                        <div class="field"><label for="service-action-input">动作</label><input id="service-action-input" name="action" required maxlength="100" placeholder="例如 workspace.read"></div>
                        <button class="btn btn-primary full" type="submit">授予服务身份</button>
                      </form></div></dialog>
                    <dialog class="card form-card modal" id="rotate-key" aria-labelledby="rotate-key-title"><header class="card-head"><h2 id="rotate-key-title">轮换应用签名公钥</h2></header><div class="card-body">
                      <form class="form-stack" method="post" action="/console/applications/key-rotate"><input type="hidden" name="csrf" value="{csrf}">
                        <div class="field"><label for="rotate-app">所属应用</label><select id="rotate-app" name="application_id" required>{app_options}</select></div>
                        <div class="field"><label for="rotate-issuer">新签发方（Issuer）</label><input id="rotate-issuer" name="issuer" required maxlength="250"></div>
                        <div class="field"><label for="rotate-key-input">新 Ed25519 签名公钥</label><input id="rotate-key-input" name="signing_public_key" required maxlength="100" placeholder="32 字节原始公钥的 base64url 编码"></div>
                        <p class="hint">旧公钥在轮换后 60 秒内仍可验证在途断言，随后失效。</p>
                        <label class="check"><input type="checkbox" name="confirm" value="yes" required> 确认轮换签名公钥</label>
                        <button class="btn outline-danger full" type="submit">轮换签名公钥</button>
                      </form></div></dialog>"##,
                    csrf = escape(&csrf),
                    app_options = if app_options.contains("<option value=\"system")
                        || app_options.len() > 40
                    {
                        app_options.clone()
                    } else {
                        r##"<option value="">暂无可用应用</option>"##.to_owned()
                    },
                    person_options = if people.is_empty() {
                        r##"<option value="">暂无可用人员</option>"##.to_owned()
                    } else {
                        person_options.clone()
                    },
                );
            }
            forms
        },
    );

    shell(
        session,
        true,
        "/console/applications",
        "03 / APPLICATIONS",
        "应用接入",
        "登记可信应用、管理签名密钥、统一登录回调与服务身份动作。",
        if session.role == Role::System {
            r##"<a class="btn secondary" href="#rotate-key">轮换签名公钥</a><a class="btn btn-primary" href="#register-app">登记应用</a>"##
        } else {
            ""
        },
        &body,
    )
}

pub(super) fn application_credential(
    session: &Session,
    app_id: &str,
    issuer: &str,
    credential: &str,
    version: i64,
) -> String {
    let csrf = session.csrf();
    let _ = csrf;
    let body = format!(
        r##"<div class="two-col"><div class="stack"><section class="card" aria-labelledby="cred-title"><div class="card-body" style-placeholder>
          <div class="banner banner-danger"><strong>仅显示一次</strong><span>离开或刷新页面后无法再次查看，请立即存入密码管理器。</span></div>
          <h2 class="wb-side-title" id="cred-title" style-placeholder>{app_id} 已登记并签发凭据</h2>
          <p class="hint">该凭据用于可信应用后端调用平台鉴权接口。</p>
          <dl class="meta-grid">
            <div><dt>应用标识</dt><dd><code class="code-inline">{app_id}</code></dd></div>
            <div><dt>签发方（Issuer）</dt><dd><code class="code-inline">{issuer}</code></dd></div>
            <div><dt>授权版本</dt><dd>v{version}</dd></div>
          </dl>
          <p class="field-label">一次性应用凭据（Bearer Token）</p>
          <div class="secret-panel"><div class="secret-value"><span class="secret-label">仅显示一次 · 离开后无法再次查看</span><code id="issued-credential">{credential}</code></div><button class="btn-on-dark" type="button" data-copy="#issued-credential">复制凭据</button></div>
          <div class="actions"><label class="check"><input type="checkbox"> 我已将凭据妥善保存到密码管理器</label></div>
          <div class="actions"><a class="btn btn-primary" href="/console/applications"><span>我已妥善保存，返回应用列表</span><span aria-hidden="true">→</span></a><button class="btn secondary" type="button" data-copy="#issued-credential">复制凭据</button></div>
        </div></section></div>
        <div class="stack"><section class="card side-card" aria-labelledby="next-title"><header class="card-head"><h2 id="next-title">接下来</h2></header><div class="inline-steps">
          <div class="inline-step"><span class="n">01</span><div><strong>配置应用后端</strong><p>将凭据写入密钥管理服务，不进入代码仓库。</p></div></div>
          <div class="inline-step"><span class="n">02</span><div><strong>验证鉴权调用</strong><p>调用 <code>/v1/decisions/check</code>，确认返回 2xx。</p></div></div>
          <div class="inline-step"><span class="n">03</span><div><strong>发布能力清单</strong><p>登记动作、资源属性、下推能力与菜单目标，然后配置回调。</p></div></div>
        </div></section>
        <div class="callout sand"><strong>不要分享或截图凭据</strong><p>若凭据泄露，请立即在应用列表轮换。凭据只保存 SHA-256 摘要。</p></div></div></div>"##,
        app_id = escape(app_id),
        issuer = escape(issuer),
        version = version,
        credential = escape(credential),
    )
    .replace(" style-placeholder", "");
    shell(
        session,
        false,
        "/console/applications",
        "03 / APPLICATIONS",
        "应用凭据已签发",
        &format!("{app_id} 已登记。凭据只在当前页面显示一次，服务端只保存 SHA-256 摘要。"),
        "",
        &body,
    )
}

/* ============================== Authorizations ============================== */

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - if month <= 2 { 1 } else { 0 };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn utc_today() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| (value.as_secs() / 86_400) as i64)
        .unwrap_or(0)
}

fn days_until(expires_on: &str) -> Option<i64> {
    let mut parts = expires_on.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: i64 = parts.next()?.parse().ok()?;
    let day: i64 = parts.next()?.parse().ok()?;
    Some(days_from_civil(year, month, day) - utc_today())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn authorizations(
    session: &Session,
    rules: Vec<ActiveRuleRow>,
    apps: Vec<(String, Vec<String>)>,
    people: Vec<(Uuid, String, Option<String>)>,
    organizations: Vec<(Uuid, String)>,
    level_policies: Vec<LevelPolicyRow>,
    level_change: Option<LevelChangeRow>,
    notice: Option<&str>,
    pager: &Pager,
) -> String {
    let csrf = session.csrf();
    let mut body = render_notice(notice, false);
    let deny_count = rules.iter().filter(|rule| rule.effect == "deny").count();
    let expiring_count = rules
        .iter()
        .filter(|rule| {
            rule.expires_on
                .as_deref()
                .and_then(days_until)
                .is_some_and(|days| (0..=7).contains(&days))
        })
        .count();
    let mut people_set = std::collections::HashSet::new();
    for rule in &rules {
        people_set.insert(rule.person_username.clone());
    }
    let _ = write!(
        body,
        r##"<div class="stat-row">
          <article class="stat"><span class="stat-label">生效授权</span><strong class="stat-value">{}</strong><span class="stat-foot">覆盖 {} 位人员</span></article>
          <article class="stat accent-clay"><span class="stat-label">明确禁止</span><strong class="stat-value">{}</strong><span class="stat-corner clay">拒绝优先</span><span class="stat-foot">优先于任何允许规则</span></article>
          <article class="stat"><span class="stat-label">7 天内到期</span><strong class="stat-value">{}</strong><span class="stat-foot">到期后立即不再参与判定</span></article>
          <article class="stat"><span class="stat-label">待复核</span><strong class="stat-value">{}</strong><span class="stat-foot">授权级别变更</span></article>
        </div>"##,
        rules.len(),
        people_set.len(),
        deny_count,
        expiring_count,
        if level_change.is_some() { 1 } else { 0 },
    );

    let mut rule_rows = String::new();
    for rule in &rules {
        let source = match rule.operation_id {
            Some(op_id) => format!(
                r##"<a class="text-link" href="/console/approvals?id={}"><code class="code-inline">{}</code></a>"##,
                op_id,
                &op_id.to_string()[..8]
            ),
            None => r##"<span class="hint">离线命令</span>"##.to_owned(),
        };
        let inactive = if rule.person_active {
            ""
        } else {
            r##" <span class="tag clay">已停用</span>"##
        };
        let _ = write!(
            rule_rows,
            r##"<tr>
              <td><div class="strong">{app}</div><div class="sub"><code>{action}</code></div><div class="tiny">来源 {source}</div></td>
              <td><div class="strong">{person}</div><div class="sub">{status_note}</div></td>
              <td>{effect}</td>
              <td>{scope}</td>
              <td class="timestamp">{expiry}</td>
              <td><form method="post" action="/console/authorizations/{id}/revoke" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><label class="inline-confirm"><input type="checkbox" name="confirm" value="yes" required><span>确认</span></label><button class="btn outline-danger xs" type="submit">撤销</button></form></td>
            </tr>"##,
            app = escape(&rule.application_id),
            action = escape(&rule.action),
            source = source,
            person = escape(&rule.person_username),
            status_note = inactive,
            effect = effect_badge(&rule.effect),
            scope = describe_condition(&rule.scope, &organizations),
            expiry = escape(rule.expires_on.as_deref().unwrap_or("长期")),
            id = rule.id,
            csrf = escape(&csrf),
        );
    }
    if rules.is_empty() {
        rule_rows.push_str(r##"<tr><td colspan="6"><div class="table-empty">当前没有生效的动作授权规则。新授权提交后需经安全管理员在审批收件箱复核生效。</div></td></tr>"##);
    }

    let standard_count = level_policies
        .iter()
        .filter(|policy| policy.level == "standard")
        .count();
    let high_count = level_policies
        .iter()
        .filter(|policy| policy.level == "high_risk")
        .count();
    let core_count = level_policies
        .iter()
        .filter(|policy| policy.level == "core")
        .count();
    let mut policy_rows = String::new();
    for policy in &level_policies {
        let _ = write!(
            policy_rows,
            r##"<div class="mini-row"><div class="mini-main"><strong>{app} · <code>{action}</code></strong><small>{effect} · 更新 {updated} UTC</small></div><div>{level} <span class="mini-count"><small>op {op}</small></span></div></div>"##,
            app = escape(&policy.application_id),
            action = escape(&policy.action),
            effect = escape(if policy.effect == "allow" {
                "允许"
            } else {
                "明确禁止"
            }),
            updated = escape(&policy.updated_at),
            level = level_badge(&policy.level),
            op = &policy.operation_id.to_string()[..8],
        );
    }
    if policy_rows.is_empty() {
        policy_rows.push_str(r##"<div class="table-empty">尚未配置授权级别规则；未配置的组合默认按高风险处理。</div>"##);
    }

    let _ = write!(
        body,
        r##"<div class="two-col"><div class="stack">
          <section class="card list-card" aria-labelledby="rules-title"><header class="card-head"><h2 id="rules-title">当前生效的动作授权</h2><span class="meta">{} 条 &nbsp;·&nbsp; 显示 {}</span></header><div class="table-wrap"><table class="tbl"><thead><tr><th scope="col">应用 · 动作</th><th scope="col">人员</th><th scope="col">效果</th><th scope="col">范围条件</th><th scope="col">有效期至</th><th scope="col">操作</th></tr></thead><tbody>{}</tbody></table></div>{}</section>
        </div><div class="stack">
          <section class="card side-card" id="level-rules" aria-labelledby="route-title"><header class="card-head"><h2 id="route-title">授权级别路由</h2><span class="meta">未配置按高风险</span></header>
            <div class="route-card-list">
              <div class="route-box standard"><div><strong>普通</strong><small>校验后直接生效</small></div><div class="route-count"><b>{standard}</b><span>类规则</span></div></div>
              <div class="route-box high"><div><strong>高风险</strong><small>需安全管理员复核</small></div><div class="route-count"><b>{high}</b><span>类规则</span></div></div>
              <div class="route-box core"><div><strong>核心</strong><small>仅集团范围可发起</small></div><div class="route-count"><b>{core}</b><span>类规则</span></div></div>
            </div>
            <div class="mini-list">{policy_rows}</div>
            <p class="side-note" style-placeholder>级别变更本身也需安全复核；待复核期间维持原级别。</p>
          </section>
          {level_pending}
        </div></div>{forms}"##,
        rules.len(),
        rules.len(),
        rule_rows,
        pager_html(pager),
        standard = standard_count,
        high = high_count,
        core = core_count,
        policy_rows = policy_rows,
        level_pending = {
            if let Some(change) = level_change {
                let op_id = change.operation_id;
                let actions = if session.role == Role::Security {
                    format!(
                        r##"<form method="post" action="/console/levels/{op_id}/approve" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input name="decision_reason" maxlength="500" placeholder="复核意见" aria-label="复核意见"><button class="btn btn-primary sm" type="submit">批准</button><button class="btn outline-danger sm" type="submit" formaction="/console/levels/{op_id}/reject">拒绝</button></form>"##,
                        csrf = escape(&csrf)
                    )
                } else if change.requester_id == session.person_id {
                    format!(
                        r##"<form method="post" action="/console/levels/{op_id}/withdraw" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><button class="btn secondary sm" type="submit">撤回</button></form>"##,
                        csrf = escape(&csrf)
                    )
                } else {
                    String::new()
                };
                format!(
                    r##"<div class="callout amber"><div class="callout-head"><span class="badge">待复核</span><span class="meta">授权级别变更 · op {op_short}</span></div><strong style-placeholder>{app} · {action}</strong><p>将 <code>{app}</code> 的 <code>{action}</code> 的授权级别设为 {level}（{effect}），由 <code>{requester}</code> 发起。{reason}</p>{actions}</div>"##,
                    op_short = &op_id.to_string()[..8],
                    app = escape(&change.application_id),
                    action = escape(&change.action),
                    level = level_badge(&change.level),
                    effect = escape(if change.effect == "allow" {
                        "允许"
                    } else {
                        "明确禁止"
                    }),
                    requester = escape(&change.requester_username),
                    reason = if change.reason.is_empty() {
                        String::new()
                    } else {
                        format!("理由：{}", escape(&change.reason))
                    },
                )
            } else {
                String::new()
            }
        },
        forms = {
            let mut forms = String::new();
            if session.role == Role::System {
                let mut app_opts = String::from(r##"<option value="">请选择有效应用</option>"##);
                let mut action_opts = String::from(r##"<option value="">请选择动作</option>"##);
                for (app_id, actions) in &apps {
                    let app_label = escape(app_id);
                    let _ = write!(
                        app_opts,
                        r##"<option value="{app_label}">{app_label}</option>"##,
                    );
                    for action in actions {
                        let action_label = escape(action);
                        let _ = write!(
                            action_opts,
                            r##"<option value="{action_label}" data-app="{app_label}">{app_label} · {action_label}</option>"##,
                        );
                    }
                }
                let mut person_opts = String::from(r##"<option value="">请选择有效人员</option>"##);
                for (person_id, username, org) in &people {
                    let label = match org.as_deref() {
                        Some(org) => format!("{username} · {org}"),
                        None => username.clone(),
                    };
                    let _ = write!(
                        person_opts,
                        r##"<option value="{id}">{label}</option>"##,
                        id = person_id,
                        label = escape(&label),
                    );
                }
                let _ = write!(
                    forms,
                    r##"<dialog class="card form-card modal wide" id="grant-form" aria-labelledby="grant-title"><header class="card-head"><h2 id="grant-title">发起动作授权申请</h2><span class="meta">提交后进入审批收件箱</span></header><div class="card-body">
                      <form class="form-stack" method="post" action="/console/authorizations"><input type="hidden" name="csrf" value="{csrf}">
                        <div class="form-grid">
                          <div class="field"><label for="grant-app">目标应用</label><select id="grant-app" name="application_id" required data-action-filter="grant-action">{app_opts}</select></div>
                          <div class="field"><label for="grant-action">动作</label><select id="grant-action" name="action" required>{action_opts}</select></div>
                          <div class="field full"><label for="grant-person">授权人员</label><select id="grant-person" name="person_id" required>{person_opts}</select></div>
                          <div class="field"><label for="grant-effect">授权效果</label><select id="grant-effect" name="effect"><option value="allow">允许（allow）</option><option value="deny">明确禁止（deny）</option></select></div>
                          <div class="field"><label for="grant-condition-attr">条件属性</label><input id="grant-condition-attr" name="condition_attribute" maxlength="100" placeholder="例如 id 或 active_member"></div>
                          <div class="field"><label for="grant-condition-op">比较方式</label><select id="grant-condition-op" name="condition_op"><option value="eq">等于（eq）</option><option value="in">属于集合（in）</option><option value="eq_subject">等于当前主体（eq_subject）</option></select></div>
                          <div class="field"><label for="grant-condition-value">比较值</label><input id="grant-condition-value" name="condition_value" maxlength="250" placeholder="in 用逗号分隔；eq_subject 可留空"></div>
                          <div class="field"><label for="grant-expires">有效期至</label><input id="grant-expires" name="expires_on" type="date"></div>
                          <div class="field full"><label for="grant-reason">申请理由</label><input id="grant-reason" name="reason" maxlength="500" placeholder="例如 项目协作只读授权"></div>
                        </div>
                        <details class="advanced"><summary>高级：自定义条件 JSON（可选，填写后覆盖上方条件）</summary><label class="sr-only" for="grant-condition">自定义条件 JSON</label><textarea id="grant-condition" name="condition" rows="4" spellcheck="false" placeholder='{{"all": [{{"op": "eq", "attribute": "id", "value": "ws-alpha"}}]}}'></textarea></details>
                        <button class="btn btn-primary full" type="submit">提交复核</button>
                      </form></div></dialog>
                    <dialog class="card form-card modal" id="level-form" aria-labelledby="level-title"><header class="card-head"><h2 id="level-title">发起授权级别变更申请</h2><span class="meta">由安全管理员复核</span></header><div class="card-body">
                      <form class="form-stack" method="post" action="/console/levels"><input type="hidden" name="csrf" value="{csrf}">
                        <div class="form-grid">
                          <div class="field"><label for="level-app">变更应用</label><select id="level-app" name="application_id" required data-action-filter="level-action">{app_opts}</select></div>
                          <div class="field"><label for="level-action">动作</label><select id="level-action" name="action" required>{action_opts}</select></div>
                          <div class="field"><label for="level-effect">效果类型</label><select id="level-effect" name="effect"><option value="allow">允许（allow）</option><option value="deny">明确禁止（deny）</option></select></div>
                          <div class="field"><label for="level-level">授权级别</label><select id="level-level" name="level"><option value="high_risk">高风险（需复核）</option><option value="standard">普通（直接生效）</option><option value="core">核心（集团直接办理）</option></select></div>
                          <div class="field full"><label for="level-reason">变更理由</label><input id="level-reason" name="reason" maxlength="500" placeholder="例如 例行只读授权改为普通"></div>
                        </div>
                        <button class="btn btn-primary full" type="submit">提交级别变更</button>
                      </form></div></dialog>"##,
                    csrf = escape(&csrf),
                );
            }
            forms
        },
    );
    body = body.replace(" style-placeholder", "");
    shell(
        session,
        true,
        "/console/authorizations",
        "04 / ACCESS GRANTS",
        "授权管理",
        "动作授权规则的生效、撤销与分级路由；明确禁止优先于任何允许。",
        if session.role == Role::System {
            r##"<a class="btn secondary" href="#level-rules">授权级别规则</a><a class="btn secondary" href="#level-form">发起级别变更</a><a class="btn btn-primary" href="#grant-form">发起授权申请</a>"##
        } else {
            ""
        },
        &body,
    )
}

/* ============================== Approvals inbox ============================== */

#[allow(clippy::too_many_arguments)]
pub(super) fn approvals(
    session: &Session,
    active_status: &str,
    counts: &[(String, i64)],
    items: Vec<ApprovalSummaryRow>,
    detail: Option<&ApprovalDetailRow>,
    detail_audits: &[ApprovalAuditRow],
    organizations: &[(Uuid, String)],
    explicit_selection: bool,
    notice: Option<&str>,
    pager: &Pager,
) -> String {
    let csrf = session.csrf();
    let total_all: i64 = counts.iter().map(|(_, n)| *n).sum();
    let count_of = |key: &str| -> i64 {
        if key == "all" {
            total_all
        } else {
            counts
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, n)| *n)
                .unwrap_or(0)
        }
    };
    let mut body = render_notice(
        notice,
        notice.is_some_and(|text| text.contains("未成功") || text.contains("失败")),
    );
    body.push_str(r##"<nav class="tabs" aria-label="审批状态筛选">"##);
    for key in [
        "all",
        "pending",
        "applied",
        "failed",
        "rejected",
        "withdrawn",
        "revoked",
    ] {
        let current = if key == active_status {
            r##" aria-current="page""##
        } else {
            ""
        };
        let _ = write!(
            body,
            r##"<a class="tab" href="/console/approvals?status={key}"{current}>{} <span class="tab-count">{}</span></a>"##,
            approval_status_label(key),
            count_of(key),
        );
    }
    body.push_str("</nav>");

    let selected_id = detail.map(|d| d.operation_id);
    let _ = write!(
        body,
        r##"<div class="approvals-split"><section class="card queue-card list-card" aria-labelledby="queue-title"><header class="card-head"><h2 id="queue-title">申请列表</h2><span class="meta">{} 条</span></header>"##,
        items.len()
    );
    if items.is_empty() {
        let _ = write!(
            body,
            r##"<div class="table-empty" role="status">当前筛选范围（{}）下没有审批申请。</div>{}</section>"##,
            approval_status_label(active_status),
            pager_html(pager)
        );
    } else {
        body.push_str(r##"<div class="queue-list">"##);
        for item in &items {
            let selected = selected_id == Some(item.operation_id);
            let op_short = &item.operation_id.to_string()[..8];
            let cross_mark = if item.same_person_cross_role {
                r##" <span class="tag amber">同人跨岗位</span>"##
            } else {
                ""
            };
            let _ = write!(
                body,
                r##"<a class="queue-item{}" href="/console/approvals?status={}&amp;id={}"><div class="queue-top"><strong>{} → {}</strong>{}</div><div class="queue-sub">{} · {}</div><div class="queue-foot"><span>发起人 {}</span><span>{}</span></div><div class="queue-meta"><span class="id-chip">op_{}</span>{cross_mark}</div></a>"##,
                if selected { " selected" } else { "" },
                escape(active_status),
                item.operation_id,
                escape(&item.application_id),
                escape(&item.target_username),
                approval_status_badge(&item.status),
                if item.effect == "allow" {
                    "允许"
                } else {
                    "明确禁止"
                },
                describe_condition(&item.scope.0, organizations),
                escape(&item.requester_username),
                escape(&item.created_at),
                op_short,
            );
        }
        body.push_str("</div>");
        body.push_str(&pager_html(pager));
        body.push_str("</section>");
    }

    body.push_str(r##"<section class="card detail-card" aria-labelledby="detail-title">"##);
    if let Some(d) = detail {
        let op_id = d.operation_id;
        let _ = write!(
            body,
            r##"<div class="detail-top"><a class="back-link" href="/console/approvals?status={}">← 返回申请列表</a></div>
            <div class="detail-heading"><h2 id="detail-title">动作授权申请</h2><span class="id-chip">op_{}</span>{}</div>
            <p class="detail-meta">提交于 {} UTC &nbsp;·&nbsp; 提交时授权版本 v{}</p>"##,
            escape(active_status),
            &op_id.to_string()[..8],
            approval_status_badge(&d.status),
            escape(&d.created_at),
            d.submitted_auth_version,
        );

        let existing_count = d
            .before_state
            .get("existing_rule_count")
            .and_then(|value| value.as_i64())
            .unwrap_or(0);
        let identical = d
            .before_state
            .get("identical_rule_exists")
            .and_then(|value| value.as_bool())
            .unwrap_or(false);
        let before_summary = if identical {
            format!(
                "提交时该人员在该应用已有 {existing_count} 条规则，且已存在完全相同的规则（可能导致执行冲突）。"
            )
        } else {
            format!("提交时该人员在该应用已有 {existing_count} 条规则，无此项授权。")
        };
        let target_state = if d.target_active {
            ""
        } else {
            r##" <span class="tag clay">当前已停用</span>"##
        };
        let app_state = if d.app_active {
            ""
        } else {
            r##" <span class="tag clay">当前已停用</span>"##
        };
        body.push_str(r##"<div class="detail-grid"><div class="detail-main">"##);
        let _ = write!(
            body,
            r##"<section class="dossier-stage" aria-labelledby="stage-request"><div class="stage-title"><span class="stage-no">01</span><h3 id="stage-request">申请 <small>提交时快照</small></h3></div>
              <dl class="ledger">
                <div><dt>目标应用</dt><dd><code>{app}</code>{app_state}</dd></div>
                <div><dt>动作</dt><dd><code>{action}</code></dd></div>
                <div><dt>目标人员</dt><dd><code>{target}</code>{target_state}</dd></div>
                <div><dt>发起人与岗位</dt><dd><code>{requester}</code> · {requester_role}</dd></div>
                <div><dt>提交时间（UTC）</dt><dd class="timestamp">{created} UTC</dd></div>
                <div><dt>提交时授权版本</dt><dd>v{submitted}</dd></div>
                <div class="full"><dt>申请理由</dt><dd>{reason}</dd></div>
              </dl>
              <div class="diff-grid">
                <div class="diff-box diff-before"><strong>变更前</strong><p>{before}</p></div>
                <div class="diff-box diff-after"><strong>拟变更后</strong><p>{effect} {action}<br>{scope}</p></div>
              </div>
            </section>"##,
            app = escape(&d.application_id),
            app_state = app_state,
            action = escape(&d.action),
            target = escape(&d.target_username),
            target_state = target_state,
            requester = escape(&d.requester_username),
            requester_role = role_label(&d.requester_role),
            created = escape(&d.created_at),
            submitted = d.submitted_auth_version,
            reason = if d.reason.is_empty() {
                "（未填写）".to_owned()
            } else {
                escape(&d.reason)
            },
            before = escape(&before_summary),
            effect = effect_badge(&d.effect),
            scope = describe_condition(&d.scope.0, organizations),
        );

        // Stage 03: execution
        body.push_str(r##"<section class="dossier-stage" aria-labelledby="stage-exec"><div class="stage-title"><span class="stage-no">03</span><h3 id="stage-exec">执行</h3></div>"##);
        match d.status.as_str() {
            "pending" => body.push_str(r##"<p class="hint">等待复核通过后执行授权写入。</p>"##),
            "rejected" | "withdrawn" => {
                body.push_str(r##"<p class="hint">申请已终止，未创建授权规则。</p>"##)
            }
            "failed" => {
                let _ = write!(
                    body,
                    r##"<p class="alert-danger" role="alert">启用失败：{}</p>
                    <dl class="ledger">
                      <div><dt>最近尝试时间（UTC）</dt><dd class="timestamp">{}</dd></div>
                      <div><dt>已重试次数</dt><dd>{}</dd></div>
                    </dl>"##,
                    escape(&d.execution_error),
                    escape(d.executed_at.as_deref().unwrap_or("—")),
                    d.retry_count,
                );
                if session.scope.is_none()
                    && (session.role == Role::Security
                        || (session.role == Role::System && d.requester_id == session.person_id))
                {
                    let _ = write!(
                        body,
                        r##"<form method="post" action="/console/approvals/{}/retry" class="actions"><input type="hidden" name="csrf" value="{}"><button class="btn btn-primary sm" type="submit">重试执行</button></form>"##,
                        op_id,
                        escape(&csrf)
                    );
                }
            }
            "applied" => {
                let rule_id_str = d
                    .rule_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "—".to_owned());
                let _ = write!(
                    body,
                    r##"<dl class="ledger">
                      <div><dt>执行结论</dt><dd>{}</dd></div>
                      <div><dt>生效规则 ID</dt><dd><code class="code-inline">{}</code></dd></div>
                      <div><dt>生效时间（UTC）</dt><dd class="timestamp">{}</dd></div>
                      <div><dt>生效授权版本</dt><dd>v{}</dd></div>
                      <div><dt>重试次数</dt><dd>{}</dd></div>
                    </dl>"##,
                    badge("ok", "已生效"),
                    escape(&rule_id_str),
                    escape(d.executed_at.as_deref().unwrap_or("—")),
                    d.executed_auth_version
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "—".to_owned()),
                    d.retry_count,
                );
                if d.rule_currently_active
                    && matches!(session.role, Role::System | Role::Security)
                    && (session.scope.is_none() || d.requester_id == session.person_id)
                    && let Some(rule_id) = d.rule_id
                {
                    let _ = write!(
                        body,
                        r##"<div class="actions"><form method="post" action="/console/authorizations/{rule_id}/revoke" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="return_to" value="approval"><input type="hidden" name="confirm" value="yes"><button class="btn outline-danger sm" type="submit">撤销此授权</button></form><span class="hint">撤销立即生效并写入审计，后续鉴权将不再命中该授权。</span></div>"##,
                        csrf = escape(&csrf)
                    );
                }
            }
            "revoked" => {
                let revoker = match (&d.revoked_by_username, &d.revoked_role) {
                    (Some(user), Some(role)) => {
                        format!("<code>{}</code> · {}", escape(user), role_label(role))
                    }
                    _ => "离线命令".to_owned(),
                };
                let _ = write!(
                    body,
                    r##"<dl class="ledger">
                      <div><dt>当前状态</dt><dd>{}</dd></div>
                      <div><dt>原规则 ID</dt><dd><code class="code-inline">{}</code></dd></div>
                      <div><dt>撤销人与岗位</dt><dd>{}</dd></div>
                      <div><dt>撤销时间（UTC）</dt><dd class="timestamp">{}</dd></div>
                      <div><dt>撤销时授权版本</dt><dd>v{}</dd></div>
                    </dl>"##,
                    badge("muted", "已撤销"),
                    d.rule_id
                        .map(|id| id.to_string())
                        .unwrap_or_else(|| "—".to_owned()),
                    revoker,
                    escape(d.revoked_at.as_deref().unwrap_or("—")),
                    d.revoked_auth_version
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "—".to_owned()),
                );
            }
            _ => {}
        }
        body.push_str("</section>");

        // Stage 04: audit
        body.push_str(r##"<section class="dossier-stage" aria-labelledby="stage-audit"><div class="stage-title"><span class="stage-no">04</span><h3 id="stage-audit">审计 <small>关联事件</small></h3>"##);
        if session.role == Role::Audit {
            let _ = write!(
                body,
                r##"<a class="text-link" href="/console/audit?operation_id={op_id}">在审计页按此操作 ID 查证 →</a>"##
            );
        }
        body.push_str("</div>");
        if detail_audits.is_empty() {
            body.push_str(r##"<p class="hint">暂无关联审计事件。</p>"##);
        } else {
            for ev in detail_audits {
                let pretty = serde_json::to_string_pretty(&ev.details)
                    .unwrap_or_else(|_| ev.details.to_string());
                let _ = write!(
                    body,
                    r##"<div class="event-mini"><span class="timestamp">{time}</span><code>{event_type}</code><span class="mini-meta">{actor} · v{version}<details class="event-details"><summary>查看</summary><pre><code>{pretty}</code></pre></details></span></div>"##,
                    time = escape(&ev.occurred_at),
                    event_type = escape(&ev.event_type),
                    actor = escape(&ev.actor),
                    version = ev.authorization_version,
                    pretty = escape(&pretty),
                );
            }
        }
        body.push_str("</section></div>");

        // Review panel aside
        body.push_str(r##"<aside class="review-panel" aria-labelledby="stage-review"><div class="stage-title"><span class="stage-no">02</span><h3 id="stage-review">复核</h3></div>"##);
        if d.status == "pending" {
            if session.role == Role::Security && session.scope.is_some() {
                body.push_str(r##"<p class="hint">机构范围的岗位不能复核授权申请，由集团安全管理员复核后生效。</p>"##);
            } else if session.role == Role::Security {
                if d.requester_id == session.person_id && session.mode == "strict" {
                    body.push_str(r##"<div class="callout amber"><p>当前处于严格模式，不能复核本人发起的申请，请由其他安全管理员办理。</p></div>"##);
                } else {
                    if d.requester_id == session.person_id && session.mode == "relaxed" {
                        body.push_str(r##"<div class="callout amber"><p>宽松模式提示：您正在以安全管理员岗位复核本人发起的申请，审批与审计记录将明确标注同人跨岗位复核。</p></div>"##);
                    }
                    let _ = write!(
                        body,
                        r##"<div class="reviewer-box"><strong>{} · 安全管理员</strong><small>批准后授权即时生效，并写入新版本 v{}。</small></div>
                        <form method="post" action="/console/approvals/{op_id}/approve"><input type="hidden" name="csrf" value="{csrf}">
                          <label class="field-label" for="approve-reason">批准意见</label>
                          <textarea id="approve-reason" name="decision_reason" maxlength="500" placeholder="核对范围及前后值无误"></textarea>
                          <button class="btn btn-primary full" type="submit">批准并生效</button>
                          <button class="btn outline-danger full" type="submit" formaction="/console/approvals/{op_id}/reject">拒绝申请</button>
                        </form>
                        <p class="hint-foot">严格模式：不能复核本人发起的申请。驳回需在意见中说明原因。</p>"##,
                        escape(&session.username),
                        d.submitted_auth_version + 1,
                        csrf = escape(&csrf),
                    );
                }
            } else if session.role == Role::System && d.requester_id == session.person_id {
                let _ = write!(
                    body,
                    r##"<p class="hint">当前处于待复核状态，尚未写入生效授权表。</p><form method="post" action="/console/approvals/{op_id}/withdraw"><input type="hidden" name="csrf" value="{csrf}"><label class="field-label" for="withdraw-reason">撤回说明</label><textarea id="withdraw-reason" name="decision_reason" maxlength="500" placeholder="可选，说明撤回原因"></textarea><button class="btn secondary full" type="submit">撤回申请</button></form>"##,
                    csrf = escape(&csrf)
                );
            } else {
                body.push_str(r##"<p class="hint">当前处于待复核状态，尚未写入生效授权表。</p>"##);
            }
        } else {
            let cross_badge = if d.same_person_cross_role {
                r##" <span class="tag amber">同人跨岗位复核（宽松模式）</span>"##
            } else {
                ""
            };
            let reviewer_html = match (&d.approver_username, &d.approver_role) {
                (Some(user), Some(role)) => format!(
                    "<code>{}</code> · {}{}",
                    escape(user),
                    role_label(role),
                    cross_badge
                ),
                _ => "（原申请人撤回，未进入安全管理员裁决）".to_owned(),
            };
            let _ = write!(
                body,
                r##"<dl class="ledger">
                  <div><dt>裁决状态</dt><dd>{}</dd></div>
                  <div class="full"><dt>复核人与岗位</dt><dd>{}</dd></div>
                  <div><dt>裁决时间（UTC）</dt><dd class="timestamp">{}</dd></div>
                  <div class="full"><dt>复核 / 关闭意见</dt><dd>{}</dd></div>
                </dl>"##,
                approval_status_badge(&d.status),
                reviewer_html,
                escape(d.decided_at.as_deref().unwrap_or("—")),
                if d.decision_reason.is_empty() {
                    "（未填写）".to_owned()
                } else {
                    escape(&d.decision_reason)
                },
            );
        }
        body.push_str(r##"<div class="review-tips"><strong>复核提示</strong><p>— 确认目标人员仍在职<br>— 确认资源条件与申请一致<br>— 确认有效期符合预期</p></div></aside></div>"##);
    } else {
        body.push_str(r##"<div class="table-empty">选择左侧申请以查看申请、复核、执行、审计四段完整记录。</div>"##);
    }
    body.push_str("</section></div>");
    let _ = explicit_selection;

    shell(
        session,
        true,
        "/console/approvals",
        "05 / REVIEW DESK",
        "审批收件箱",
        "所有改变权限边界的申请，都在这里被复核、签发或撤回。",
        r##"<a class="btn secondary" href="/console/audit">审计检索</a>"##,
        &body,
    )
}

/* ============================== Appointments ============================== */

#[allow(clippy::too_many_arguments)]
pub(super) fn appointments(
    session: &Session,
    rows: Vec<AppointmentRow>,
    changes: Vec<AppointmentChangeRow>,
    people: Vec<(Uuid, String, bool)>,
    organizations: Vec<(Uuid, String)>,
    mode_changes: Vec<ModeChangeRow>,
    conflicts: Vec<(String, String)>,
    notice: Option<&str>,
    pager: &Pager,
) -> String {
    let csrf = session.csrf();
    let mut body = render_notice(notice, false);
    let role_codes = ["system_admin", "security_admin", "audit_admin"];
    let mut role_cards = String::new();
    for (index, role_code) in role_codes.into_iter().enumerate() {
        let appointment = rows
            .iter()
            .find(|row| row.role == *role_code && !row.scoped)
            .or_else(|| rows.iter().find(|row| row.role == *role_code));
        let (username, status, scope_label, concurrent, pending_revoke) = match appointment {
            Some(row) => (
                escape(&row.username),
                if row.active {
                    badge("ok", "在任")
                } else {
                    badge("muted", "已停用")
                },
                escape(&row.scope_label),
                if row.concurrent { "有兼任" } else { "无" },
                if row.scoped && session.role == Role::System {
                    Some(row.id)
                } else {
                    None
                },
            ),
            None => (
                "未任命".to_owned(),
                badge("muted", "空缺"),
                "—".to_owned(),
                "—",
                None,
            ),
        };
        let revoke_form = pending_revoke.map_or_else(String::new, |id| {
            format!(
                r##"<form method="post" action="/console/appointments/{id}/revoke-request" class="actions"><input type="hidden" name="csrf" value="{csrf}"><button class="btn outline-danger xs" type="submit">申请撤销</button></form>"##,
                csrf = escape(&csrf)
            )
        });
        let _ = write!(
            role_cards,
            r##"<article class="card role-card"><div class="role-code">0{n:01} / {code}</div><h3><span role="rowheader">{role}</span></h3><div class="role-person"><span class="avatar lg dark" aria-hidden="true">{initial}</span><div class="role-person-main"><strong>{username}</strong><small>{scope}</small></div>{status}</div><div class="role-foot"><span>管理范围 &nbsp;{scope}</span><span>兼任 &nbsp;{concurrent}</span></div>{revoke_form}</article>"##,
            n = index + 1,
            code = match role_code {
                "system_admin" => "SYSTEM ADMIN",
                "security_admin" => "SECURITY ADMIN",
                _ => "AUDIT ADMIN",
            },
            role = role_label(role_code),
            initial = escape(&avatar_initial(&username)),
            username = username,
            scope = scope_label,
            status = status,
            concurrent = concurrent,
            revoke_form = revoke_form,
        );
    }

    let mode_banner = if session.mode == "strict" {
        r##"<div class="mode-banner"><div class="mode-left"><span class="mode-chip">严格模式</span><p>同一人不得在重叠范围内兼任两个三员岗位；复核生效后，原持有人会话立即失效。</p></div><a href="#mode-history">查看模式变更记录 &nbsp;→</a></div>"##
    } else {
        r##"<div class="mode-banner"><div class="mode-left"><span class="mode-chip">宽松模式</span><p>允许重叠范围兼任；同人跨岗位复核会在审批与审计记录中明确标记。</p></div><a href="#mode-history">查看模式变更记录 &nbsp;→</a></div>"##
    };

    let mut change_rows = String::new();
    for change in &changes {
        let op_id = change.operation_id;
        let cross = if change.same_person_cross_role {
            r##" <span class="tag amber">同人跨岗位</span>"##
        } else {
            ""
        };
        let change_text = match (&change.from_username, &change.to_username) {
            (Some(from), Some(to)) => format!(
                "<code>{}</code> → <code>{}</code>",
                escape(from),
                escape(to)
            ),
            (None, Some(to)) => format!("新任 <code>{}</code>", escape(to)),
            (Some(from), None) => format!("撤销 <code>{}</code>", escape(from)),
            (None, None) => "—".to_owned(),
        };
        let reviewer = match &change.approver_username {
            Some(user) => format!(" → <code>{}</code>{cross}", escape(user)),
            None => " · 待复核".to_owned(),
        };
        let actions = if change.status != "pending" {
            r##"<span class="faint">—</span>"##.to_owned()
        } else if session.role == Role::Security {
            format!(
                r##"<form method="post" action="/console/appointments/{op_id}/approve" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input name="decision_reason" maxlength="500" placeholder="复核意见" aria-label="复核意见"><button class="btn btn-primary xs" type="submit">批准</button><button class="btn outline-danger xs" type="submit" formaction="/console/appointments/{op_id}/reject">拒绝</button></form>"##,
                csrf = escape(&csrf),
            )
        } else if change.requester_id == session.person_id {
            format!(
                r##"<form method="post" action="/console/appointments/{op_id}/withdraw" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><button class="btn secondary xs" type="submit">撤回</button></form>"##,
                csrf = escape(&csrf),
            )
        } else {
            r##"<span class="faint">—</span>"##.to_owned()
        };
        let _ = write!(
            change_rows,
            r##"<tr><td><div class="strong">{op_short}</div><div class="tiny">{created} UTC</div>{reason}</td><td><div class="strong">{role} · {scope}</div><div class="sub">{change_text}</div><div class="tiny">{kind} · 发起人 {requester}</div></td><td>{status}{approver}{decision}</td><td>{actions}</td></tr>"##,
            op_short = &op_id.to_string()[..8],
            created = escape(&change.created_at),
            reason = if change.reason.is_empty() {
                String::new()
            } else {
                format!(r##"<div class="tiny">{}</div>"##, escape(&change.reason))
            },
            role = role_label(&change.role),
            scope = escape(&change.scope_label),
            kind = change_kind_label(&change.kind),
            requester = escape(&change.requester_username),
            status = approval_status_badge(&change.status),
            approver = reviewer,
            decision = if change.decision_reason.is_empty() {
                String::new()
            } else {
                format!(
                    r##"<div class="tiny">{}</div>"##,
                    escape(&change.decision_reason)
                )
            },
        );
    }
    if changes.is_empty() {
        change_rows.push_str(r##"<tr><td colspan="4"><div class="table-empty">当前没有任命变更申请。系统管理员发起变更后，由安全管理员在此复核。</div></td></tr>"##);
    }

    let mut mode_rows = String::new();
    for change in &mode_changes {
        let op_id = change.operation_id;
        let reviewer = match &change.approver_username {
            Some(user) => format!(" → <code>{}</code>", escape(user)),
            None => " · 待复核".to_owned(),
        };
        let cross = if change.same_person_cross_role {
            r##" <span class="tag amber">同人跨岗位</span>"##
        } else {
            ""
        };
        let actions = if change.status != "pending" {
            r##"<span class="faint">—</span>"##.to_owned()
        } else if session.role == Role::Security {
            format!(
                r##"<form method="post" action="/console/mode/{op_id}/approve" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input name="decision_reason" maxlength="500" placeholder="复核意见" aria-label="复核意见"><button class="btn btn-primary xs" type="submit">批准</button><button class="btn outline-danger xs" type="submit" formaction="/console/mode/{op_id}/reject">拒绝</button></form>"##,
                csrf = escape(&csrf),
            )
        } else if change.requester_id == session.person_id {
            format!(
                r##"<form method="post" action="/console/mode/{op_id}/withdraw" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><button class="btn secondary xs" type="submit">撤回</button></form>"##,
                csrf = escape(&csrf),
            )
        } else {
            r##"<span class="faint">—</span>"##.to_owned()
        };
        let _ = write!(
            mode_rows,
            r##"<tr><td><div class="strong">{op_short}</div><div class="tiny">{created} UTC</div></td><td><strong>{from} → {to}</strong>{reason}</td><td>{status}</td><td><code>{requester}</code>{reviewer}{cross}{decision}</td><td>{actions}</td></tr>"##,
            op_short = &op_id.to_string()[..8],
            created = escape(&change.created_at),
            from = mode_label(&change.from_mode),
            to = mode_label(&change.to_mode),
            reason = if change.reason.is_empty() {
                String::new()
            } else {
                format!(r##"<div class="tiny">{}</div>"##, escape(&change.reason))
            },
            status = approval_status_badge(&change.status),
            requester = escape(&change.requester_username),
            reviewer = reviewer,
            cross = cross,
            decision = if change.decision_reason.is_empty() {
                String::new()
            } else {
                format!(
                    r##"<div class="tiny">{}</div>"##,
                    escape(&change.decision_reason)
                )
            },
        );
    }
    if mode_changes.is_empty() {
        mode_rows.push_str(r##"<tr><td colspan="5"><div class="table-empty">当前没有治理模式变更申请。</div></td></tr>"##);
    }

    let conflicts_html = if conflicts.is_empty() {
        String::new()
    } else {
        let mut list = String::new();
        for (role, user) in &conflicts {
            let _ = write!(
                list,
                "{}（<code>{}</code>） ",
                role_label(role),
                escape(user)
            );
        }
        format!(
            r##"<div class="callout amber"><strong>存在重叠范围的兼任任命</strong><p>切换到严格模式前必须先解除：{list}</p></div>"##
        )
    };

    let total_scoped = rows.iter().filter(|row| row.scoped).count();
    let mut bar_rows = String::new();
    for role_code in role_codes {
        let count = conflicts
            .iter()
            .filter(|(role, _)| role == role_code)
            .count();
        let _ = write!(
            bar_rows,
            r##"<div class="bar-row"><span>{}</span><progress max="3" value="{}">{}</progress><span class="num">{}</span></div>"##,
            role_label(role_code),
            count.min(3),
            count.min(3),
            count,
        );
    }

    let mut rule_list = String::new();
    for (code, title, desc) in [
        ("strict", "严格模式", "同一人不得在重叠范围兼任三员岗位。"),
        (
            "relaxed",
            "宽松模式",
            "允许重叠范围兼任，并标记同人跨岗位复核。",
        ),
    ] {
        let current = if session.mode == code { " current" } else { "" };
        let _ = write!(
            rule_list,
            r##"<div class="rule-item{current}"><strong>{title}</strong><span>{desc}</span></div>"##
        );
    }
    rule_list.push_str(
        r##"<div class="rule-item"><strong>机构范围</strong><span>仅能办理本机构及下级人员，不能复核高风险授权。</span></div><div class="rule-item"><strong>初始口令</strong><span>被任命人尚无控制台账号时由系统管理员填写。</span></div><div class="rule-item"><strong>生效方式</strong><span>复核通过后立即生效，原持有人岗位会话失效。</span></div>"##,
    );

    let mut forms = String::new();
    if session.role == Role::System {
        let mut person_opts = String::from(r##"<option value="">请选择有效人员</option>"##);
        for (id, username, has_account) in &people {
            let suffix = if *has_account {
                ""
            } else {
                "（尚无控制台账号）"
            };
            let _ = write!(
                person_opts,
                r##"<option value="{id}">{username}{suffix}</option>"##,
                id = id,
                username = escape(username),
                suffix = suffix,
            );
        }
        let mut org_opts = String::from(r##"<option value="">请选择机构</option>"##);
        for (id, name) in &organizations {
            let _ = write!(
                org_opts,
                r##"<option value="{id}">{name}</option>"##,
                id = id,
                name = escape(name)
            );
        }
        let _ = write!(
            forms,
            r##"<dialog class="card form-card modal" id="change-appointment" aria-labelledby="change-title"><header class="card-head"><h2 id="change-title">变更集团任命</h2></header><div class="card-body"><p class="hint">提交后由安全管理员复核；复核通过后任命立即生效，原持有人的该岗位会话同时失效。</p>
              <form class="form-stack" method="post" action="/console/appointments"><input type="hidden" name="csrf" value="{csrf}">
                <div class="field"><label for="appt-role">变更岗位</label><select id="appt-role" name="role" required><option value="system_admin">系统管理员</option><option value="security_admin">安全管理员</option><option value="audit_admin">审计管理员</option></select></div>
                <div class="field"><label for="appt-person">新任人员</label><select id="appt-person" name="person_id" required>{person_opts}</select></div>
                <div class="field"><label for="appt-password">初始口令</label><input id="appt-password" name="password" type="password" minlength="12" maxlength="128" autocomplete="new-password" placeholder="仅被任命人尚无控制台账号时填写"></div>
                <div class="field"><label for="appt-reason">申请理由</label><input id="appt-reason" name="reason" maxlength="500" placeholder="例如 岗位轮换"></div>
                <button class="btn btn-primary full" type="submit">提交复核</button>
              </form></div></dialog>
            <dialog class="card form-card modal" id="scoped-appointment" aria-labelledby="scoped-title"><header class="card-head"><h2 id="scoped-title">新增机构范围任命</h2></header><div class="card-body"><p class="hint">机构范围任命只能办理本机构及下级机构的人员和授权；核心授权仅集团可办理。</p>
              <form class="form-stack" method="post" action="/console/appointments/scoped"><input type="hidden" name="csrf" value="{csrf}">
                <div class="field"><label for="scoped-role">任命岗位</label><select id="scoped-role" name="role" required><option value="system_admin">系统管理员</option><option value="security_admin">安全管理员</option><option value="audit_admin">审计管理员</option></select></div>
                <div class="field"><label for="scoped-org">机构</label><select id="scoped-org" name="organization_id" required>{org_opts}</select></div>
                <div class="field"><label for="scoped-person">任命人员</label><select id="scoped-person" name="person_id" required>{person_opts}</select></div>
                <div class="field"><label for="scoped-password">初始口令</label><input id="scoped-password" name="password" type="password" minlength="12" maxlength="128" autocomplete="new-password" placeholder="仅被任命人尚无控制台账号时填写"></div>
                <div class="field"><label for="scoped-reason">申请理由</label><input id="scoped-reason" name="reason" maxlength="500" placeholder="例如 华东分公司系统管理员"></div>
                <button class="btn btn-primary full" type="submit">提交复核</button>
              </form></div></dialog>
            <dialog class="card form-card modal" id="mode-request" aria-labelledby="mode-form-title"><header class="card-head"><h2 id="mode-form-title">发起治理模式变更申请</h2></header><div class="card-body"><p class="hint">提交后由安全管理员复核；生效后复核规则立即按新模式执行。</p>
              <form class="form-stack" method="post" action="/console/mode"><input type="hidden" name="csrf" value="{csrf}">
                <div class="field"><label for="mode-target">目标模式</label><select id="mode-target" name="mode"><option value="strict">严格模式</option><option value="relaxed">宽松模式</option></select></div>
                <div class="field"><label for="mode-reason">申请理由</label><input id="mode-reason" name="reason" maxlength="500" placeholder="例如 解除兼任后收紧复核"></div>
                <button class="btn btn-primary full" type="submit">提交复核</button>
              </form></div></dialog>"##,
            csrf = escape(&csrf),
            person_opts = person_opts,
            org_opts = org_opts,
        );
    }

    let _ = write!(
        body,
        r##"<div class="role-cards">{role_cards}</div>{mode_banner}{conflicts_html}
        <div class="two-col"><div class="stack">
          <section class="card list-card" id="appointment-history" aria-labelledby="changes-title"><header class="card-head"><h2 id="changes-title">任命变更申请</h2><span class="meta">{changes_total} 条 &nbsp;·&nbsp; {changes_pending} 条待复核</span></header><div class="table-wrap"><table class="tbl"><thead><tr><th scope="col">申请</th><th scope="col">岗位与范围 / 变更</th><th scope="col">状态</th><th scope="col">操作</th></tr></thead><tbody>{change_rows}</tbody></table></div>{pager}</section>
          <section class="card list-card" id="mode-history" aria-labelledby="mode-title"><header class="card-head"><h2 id="mode-title">治理模式变更</h2><span class="meta">当前：{current_mode}</span></header><div class="table-wrap"><table class="tbl"><thead><tr><th scope="col">申请</th><th scope="col">变更</th><th scope="col">状态</th><th scope="col">发起与复核</th><th scope="col">操作</th></tr></thead><tbody>{mode_rows}</tbody></table></div></section>
        </div><div class="stack">
          <section class="card side-card" aria-labelledby="overlap-title"><header class="card-head"><h2 id="overlap-title">范围与兼任</h2>{overlap_badge}</header><div class="card-body" style-placeholder>{bar_rows}</div><div class="summary-split"><div><span>重叠兼任</span><strong>{conflict_count} 人</strong></div><div><span>机构范围任命</span><strong>{scoped_count} 项</strong></div></div></section>
          <section class="card side-card" aria-labelledby="rules-rule-title"><header class="card-head"><h2 id="rules-rule-title">任命规则</h2></header><div class="rule-list">{rule_list}</div></section>
        </div></div>{forms}"##,
        changes_total = changes.len(),
        changes_pending = changes
            .iter()
            .filter(|change| change.status == "pending")
            .count(),
        conflict_count = conflicts.len(),
        scoped_count = total_scoped,
        change_rows = change_rows,
        pager = pager_html(pager),
        current_mode = mode_label(&session.mode),
        mode_rows = mode_rows,
        overlap_badge = if conflicts.is_empty() {
            badge("ok", "无重叠")
        } else {
            badge("danger", "存在冲突")
        },
        bar_rows = bar_rows,
        rule_list = rule_list,
        forms = forms,
    );
    body = body.replace(" style-placeholder", "");
    let actions = if session.role == Role::System {
        r##"<a class="btn secondary" href="#appointment-history">查看任命历史</a><a class="btn secondary" href="#scoped-appointment">新增机构任命</a><a class="btn secondary" href="#mode-request">发起模式变更</a><a class="btn btn-primary" href="#change-appointment">变更集团任命</a>"##
    } else {
        r##"<a class="btn secondary" href="#appointment-history">查看任命历史</a>"##
    };
    shell(
        session,
        true,
        "/console/appointments",
        "06 / APPOINTMENTS",
        "三员任命",
        "三员岗位的任命、范围与复核；严格模式下禁止重叠范围兼任。",
        actions,
        &body,
    )
}

/* ============================== Menus ============================== */

fn visibility_label(item: &MenuItemRow) -> String {
    match (&item.visible_to[..], &item.organization_name) {
        ("organization", Some(name)) => format!("机构 {}", escape(name)),
        ("organization", None) => "机构".to_owned(),
        _ => "全部人员".to_owned(),
    }
}

fn menu_diff_class(change: &str) -> (&'static str, &'static str, &'static str) {
    match change {
        "新增" => ("added", "add", "+"),
        "修改" => ("modified", "mod", "~"),
        "删除" => ("deleted", "del", "-"),
        _ => ("", "mod", "~"),
    }
}

fn render_menu_tree(
    items: &[&MenuItemRow],
    parent_id: Option<&str>,
    depth: usize,
    diffs: &std::collections::HashMap<String, (String, String)>,
    out: &mut String,
) {
    let mut children: Vec<&MenuItemRow> = items
        .iter()
        .copied()
        .filter(|item| item.parent_id.as_deref() == parent_id)
        .collect();
    children.sort_by(|a, b| a.position.cmp(&b.position).then_with(|| a.id.cmp(&b.id)));
    for item in children {
        let diff = diffs.get(&item.id);
        let (row_class, badge_html) = match diff {
            Some((change, _)) => {
                let (row_class, chip_class, sym) = menu_diff_class(change);
                (
                    row_class,
                    format!(
                        r##"<span class="diff-chip {chip_class}"><span class="sym">{sym}</span> {change}</span>"##
                    ),
                )
            }
            None => ("", String::new()),
        };
        let _ = write!(
            out,
            r##"<div class="tree-row depth-{depth} {row_class}"><span class="caret" aria-hidden="true">{caret}</span><div class="tree-main"><div class="tree-label">{label}</div><div class="tree-page">{page}</div></div><span class="tree-vis">{visible}</span><span class="tree-badge">{badge_html}</span></div>"##,
            depth = depth.min(3),
            caret = if depth == 0 { "·" } else { "└" },
            label = escape(&item.label),
            page = escape(&item.page),
            visible = visibility_label(item),
        );
        render_menu_tree(items, Some(&item.id), depth + 1, diffs, out);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn menus(
    session: &Session,
    applications: Vec<String>,
    selected: Option<String>,
    published: Vec<MenuItemRow>,
    draft: Vec<MenuItemRow>,
    diffs: Vec<MenuDiffRow>,
    pending: Option<MenuChangeRow>,
    version: i64,
    organizations: Vec<(Uuid, String)>,
    app_items: Vec<crate::capability::MenuItemDecl>,
    notice: Option<&str>,
) -> String {
    let csrf = session.csrf();
    let mut body = render_notice(notice, false);
    body.push_str(r##"<div class="tab-row"><nav class="tabs app-tabs" aria-label="应用选择">"##);
    for application_id in &applications {
        let current = if selected.as_deref() == Some(application_id.as_str()) {
            r##" aria-current="page""##
        } else {
            ""
        };
        let _ = write!(
            body,
            r##"<a class="tab" href="/console/menus?application_id={}"{current}>{}</a>"##,
            encode_query(application_id),
            escape(application_id)
        );
    }
    let _ = write!(
        body,
        r##"</nav><span class="tab-row-meta">已发布 v{version} &nbsp;·&nbsp; {} 项变更待发布</span></div>"##,
        diffs.len()
    );

    let added = diffs.iter().filter(|row| row.change == "新增").count();
    let modified = diffs.iter().filter(|row| row.change == "修改").count();
    let deleted = diffs.iter().filter(|row| row.change == "删除").count();
    let diff_map: std::collections::HashMap<String, (String, String)> = diffs
        .iter()
        .map(|row| (row.id.clone(), (row.change.to_owned(), row.summary.clone())))
        .collect();
    let draft_refs: Vec<&MenuItemRow> = draft.iter().collect();
    let mut tree = String::new();
    render_menu_tree(&draft_refs, None, 0, &diff_map, &mut tree);
    let draft_ids: std::collections::HashSet<&str> =
        draft.iter().map(|item| item.id.as_str()).collect();
    for item in &published {
        if !draft_ids.contains(item.id.as_str())
            && let Some((change, _)) = diff_map.get(&item.id)
        {
            let (row_class, chip_class, sym) = menu_diff_class(change);
            let _ = write!(
                tree,
                r##"<div class="tree-row depth-0 {row_class}"><span class="caret" aria-hidden="true">·</span><div class="tree-main"><div class="tree-label">{label}</div><div class="tree-page">{page}</div></div><span class="tree-vis">{visible}</span><span class="tree-badge"><span class="diff-chip {chip_class}"><span class="sym">{sym}</span> {change}</span></span></div>"##,
                label = escape(&item.label),
                page = escape(&item.page),
                visible = visibility_label(item),
            );
        }
    }
    if tree.is_empty() {
        tree.push_str(r##"<div class="table-empty">该应用的草稿与生效版本均无菜单项。</div>"##);
    }

    let mut app_item_rows = String::new();
    for item in &app_items {
        let _ = write!(
            app_item_rows,
            r##"<div class="event-mini"><code>{id}</code><span>{label} · {page}</span><span>{vis}</span></div>"##,
            id = escape(&item.id),
            label = escape(&item.label),
            page = escape(&item.page),
            vis = if item.visible_to == "organization" {
                "指定机构"
            } else {
                "全部人员"
            },
        );
    }

    let mut draft_manage = String::new();
    if session.role == Role::System && !draft.is_empty() {
        draft_manage.push_str(r##"<details class="draft-details"><summary>管理草稿项</summary><div class="table-wrap"><table class="tbl"><thead><tr><th scope="col">标识</th><th scope="col">名称</th><th scope="col">操作</th></tr></thead><tbody>"##);
        for item in &draft {
            let _ = write!(
                draft_manage,
                r##"<tr><td><code class="code-inline">{id}</code></td><td>{label}</td><td><form method="post" action="/console/menus/items/delete" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="application_id" value="{app}"><input type="hidden" name="id" value="{id}"><label class="inline-confirm"><input type="checkbox" name="confirm" value="yes" required><span>确认</span></label><button class="btn outline-danger xs" type="submit">删除</button></form></td></tr>"##,
                id = escape(&item.id),
                label = escape(&item.label),
                csrf = escape(&csrf),
                app = escape(selected.as_deref().unwrap_or("")),
            );
        }
        draft_manage.push_str("</tbody></table></div></details>");
    }

    let pending_html = pending.as_ref().map_or_else(String::new, |change| {
        let op_id = change.operation_id;
        let actions = if session.role == Role::Security {
            format!(
                r##"<form method="post" action="/console/menus/{op_id}/approve" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input name="decision_reason" maxlength="500" placeholder="复核意见" aria-label="复核意见"><button class="btn btn-primary sm" type="submit">批准并发布</button><button class="btn outline-danger sm" type="submit" formaction="/console/menus/{op_id}/reject">拒绝</button></form>"##,
                csrf = escape(&csrf)
            )
        } else if change.requester_id == session.person_id {
            format!(
                r##"<form method="post" action="/console/menus/{op_id}/withdraw" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><button class="btn secondary sm" type="submit">撤回</button></form>"##,
                csrf = escape(&csrf)
            )
        } else {
            String::new()
        };
        format!(
            r##"<div class="callout amber"><div class="callout-head"><span class="badge">待复核</span><span class="meta">菜单发布 · op {op_short}</span></div><strong>{app} 菜单发布申请</strong><p>申请发布应用 <code>{app}</code> 的菜单草稿，由 <code>{requester}</code> 发起。{reason}</p>{actions}</div>"##,
            op_short = &op_id.to_string()[..8],
            app = escape(&change.application_id),
            requester = escape(&change.requester_username),
            reason = if change.reason.is_empty() {
                String::new()
            } else {
                format!("理由：{}", escape(&change.reason))
            },
        )
    });

    let mut parent_opts = String::from(r##"<option value="">顶层</option>"##);
    let mut seen = std::collections::HashSet::new();
    for item in draft.iter().chain(published.iter()) {
        if seen.insert(item.id.clone()) {
            let _ = write!(
                parent_opts,
                r##"<option value="{id}">{id}</option>"##,
                id = escape(&item.id)
            );
        }
    }
    let mut org_opts = String::from(r##"<option value="">不指定机构</option>"##);
    for (id, name) in &organizations {
        let _ = write!(
            org_opts,
            r##"<option value="{id}">{name}</option>"##,
            id = id,
            name = escape(name)
        );
    }
    let application_id = selected.clone().unwrap_or_default();

    let review_hint = if session.role == Role::System {
        String::new()
    } else {
        r##"<section class="card side-card" aria-labelledby="menu-review-title"><header class="card-head"><h2 id="menu-review-title">发布复核</h2></header><div class="card-body"><p class="hint">菜单草稿仅系统管理员可编辑。待复核的发布申请会显示在本页，由安全管理员批准或拒绝。</p></div></section>"##.to_owned()
    };
    let dialogs = if session.role == Role::System {
        format!(
            r##"<dialog class="card form-card modal wide" id="edit-menu" aria-labelledby="edit-menu-title"><header class="card-head"><h2 id="edit-menu-title">编辑菜单项</h2><span class="badge">草稿</span></header><div class="card-body">
                <form class="form-stack" method="post" action="/console/menus/items"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="application_id" value="{app}">
                  <div class="form-grid">
                    <div class="field"><label for="menu-id">菜单项标识</label><input id="menu-id" name="id" maxlength="100" placeholder="例如 analytics" required></div>
                    <div class="field"><label for="menu-parent">上级标识</label><select id="menu-parent" name="parent_id">{parent_opts}</select></div>
                    <div class="field"><label for="menu-label">名称</label><input id="menu-label" name="label" maxlength="100" required></div>
                    <div class="field"><label for="menu-page">页面目标</label><input id="menu-page" name="page" maxlength="250" placeholder="例如 /reports/analytics" required></div>
                    <div class="field"><label for="menu-position">顺序</label><input id="menu-position" name="position" type="number" min="0" value="0" required></div>
                    <div class="field"><label for="menu-visible">可见范围</label><select id="menu-visible" name="visible_to"><option value="all">全部人员</option><option value="organization">指定机构</option></select></div>
                    <div class="field full"><label for="menu-org">机构</label><select id="menu-org" name="organization_id">{org_opts}</select></div>
                  </div>
                  <div class="actions"><button class="btn btn-primary" type="submit">保存草稿</button><button class="btn ghost sm" type="reset">放弃更改</button></div>
                </form>
              </div></dialog>
              <dialog class="card form-card modal" id="publish-menu" aria-labelledby="publish-menu-title"><header class="card-head"><h2 id="publish-menu-title">发布菜单草稿</h2><span class="meta">安全管理员复核</span></header><div class="card-body">
                <form class="form-stack" method="post" action="/console/menus/publish"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="application_id" value="{app}">
                  <div class="field"><label for="menu-reason">申请理由</label><input id="menu-reason" name="reason" maxlength="500" placeholder="例如 新增工作区入口并调整报表机构范围"></div>
                  <button class="btn btn-primary full" type="submit">提交发布申请 <span aria-hidden="true">→</span></button>
                  <p class="hint">提交后由安全管理员复核；草稿冻结至复核结束，发布后应用侧读取到新的发布版本。</p>
                </form>
                <div class="banner banner-ok"><strong>发布后</strong><span>新菜单随版本 v{next_version} 立即对应用生效；应用下一次读取菜单时看到新结构。</span></div>
              </div></dialog>"##,
            csrf = escape(&csrf),
            app = escape(&application_id),
            parent_opts = parent_opts,
            org_opts = org_opts,
            next_version = version + 1,
        )
    } else {
        String::new()
    };

    let _ = write!(
        body,
        r##"<div class="single-col"><section class="card list-card" aria-labelledby="tree-title"><header class="card-head"><h2 id="tree-title">菜单树 · 草稿预览</h2><span class="meta">与生效版本 v{version} 比较</span></header>
          <div class="diff-chips"><span class="diff-chip add"><span class="sym">+</span> {added} 新增</span><span class="diff-chip mod"><span class="sym">~</span> {modified} 修改</span><span class="diff-chip del"><span class="sym">−</span> {deleted} 删除</span></div>
          <div class="list-scroll card-scroll">
            <div class="tree">{tree}</div>
            <div class="tree-notes"><p>菜单项标识全局唯一；上级不可见时，下级菜单不会下发。</p><p>草稿不影响应用读取的菜单；发布复核通过后版本递增并生效。</p>{app_items_detail}</div>
            {draft_manage}
          </div>
        </section>{pending_html}{review_hint}</div>{dialogs}"##,
        version = version,
        added = added,
        modified = modified,
        deleted = deleted,
        tree = tree,
        app_items_detail = if app_item_rows.is_empty() {
            String::new()
        } else {
            format!(
                r##"<details class="draft-details"><summary>应用登记的菜单项（随能力清单发布）</summary><div class="table-wrap"><table class="tbl"><thead><tr><th scope="col">标识</th><th scope="col">名称 / 页面</th><th scope="col">可见范围</th></tr></thead><tbody>{app_item_rows}</tbody></table></div></details>"##
            )
        },
        draft_manage = draft_manage,
        pending_html = pending_html,
        review_hint = review_hint,
        dialogs = dialogs,
    );

    shell(
        session,
        true,
        "/console/menus",
        "07 / NAVIGATION",
        "菜单管理",
        "以草稿、差异、复核、发布四个阶段管理应用导航结构；草稿不影响应用读取。",
        if session.role == Role::System {
            r##"<a class="btn secondary" href="#edit-menu">编辑菜单项</a><a class="btn btn-primary" href="#publish-menu">发布菜单草稿</a>"##
        } else {
            ""
        },
        &body,
    )
}

/* ============================== Policies ============================== */

fn policy_subject_label(rule: &PolicyRuleRow) -> String {
    match (&rule.subject_kind[..], &rule.organization_name) {
        ("organization", Some(name)) => format!("机构 {}（含下级）", escape(name)),
        ("organization", None) => "机构".to_owned(),
        ("service", _) => "服务身份".to_owned(),
        _ => "全部人员".to_owned(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn policies(
    session: &Session,
    applications: Vec<String>,
    selected: Option<String>,
    published: Vec<PolicyRuleRow>,
    draft: Vec<PolicyRuleRow>,
    diffs: Vec<PolicyDiffRow>,
    pending: Option<PolicyChangeRow>,
    version: i64,
    organizations: Vec<(Uuid, String)>,
    actions: Vec<String>,
    notice: Option<&str>,
) -> String {
    let csrf = session.csrf();
    let mut body = render_notice(notice, false);
    body.push_str(r##"<div class="tab-row"><nav class="tabs app-tabs" aria-label="应用选择">"##);
    for application_id in &applications {
        let current = if selected.as_deref() == Some(application_id.as_str()) {
            r##" aria-current="page""##
        } else {
            ""
        };
        let _ = write!(
            body,
            r##"<a class="tab" href="/console/policies?application_id={}"{current}>{}</a>"##,
            encode_query(application_id),
            escape(application_id)
        );
    }
    let _ = write!(
        body,
        r##"</nav><span class="tab-row-meta">生效版本 v{version} &nbsp;·&nbsp; {} 条规则 &nbsp;·&nbsp; {} 项草稿变更</span></div>"##,
        published.len(),
        diffs.len()
    );

    let mut published_rows = String::new();
    for rule in &published {
        let _ = write!(
            published_rows,
            r##"<tr><td><span class="tag mono">{id}</span></td><td><code>{action}</code></td><td>{effect}</td><td>{subject}</td><td>{scope}</td></tr>"##,
            id = escape(&rule.id),
            action = escape(&rule.action),
            effect = effect_badge(&rule.effect),
            subject = policy_subject_label(rule),
            scope = describe_condition(&rule.scope, &organizations),
        );
    }
    if published.is_empty() {
        published_rows.push_str(r##"<tr><td colspan="5"><div class="table-empty">该应用尚未发布任何策略规则，判定只使用个人授权。</div></td></tr>"##);
    }

    let mut diff_items = String::new();
    for row in &diffs {
        let (_, class, sym) = menu_diff_class(row.change);
        let _ = write!(
            diff_items,
            r##"<div class="diff-item {class}"><span class="diff-sym" aria-hidden="true">{sym}</span><div><strong>{} {}</strong><p>{}</p></div></div>"##,
            escape(row.change),
            escape(&row.id),
            escape(&row.summary),
        );
    }
    if diff_items.is_empty() {
        diff_items.push_str(r##"<div class="table-empty">草稿与当前生效策略一致。</div>"##);
    }

    let mut draft_rows = String::new();
    for rule in &draft {
        let delete = if session.role == Role::System {
            format!(
                r##"<form method="post" action="/console/policies/rules/delete" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="application_id" value="{app}"><input type="hidden" name="id" value="{id}"><label class="inline-confirm"><input type="checkbox" name="confirm" value="yes" required><span>确认</span></label><button class="btn outline-danger xs" type="submit">删除</button></form>"##,
                csrf = escape(&csrf),
                app = escape(selected.as_deref().unwrap_or("")),
                id = escape(&rule.id),
            )
        } else {
            r##"<span class="faint">—</span>"##.to_owned()
        };
        let _ = write!(
            draft_rows,
            r##"<tr><td><span class="tag mono">{id}</span></td><td><code>{action}</code></td><td>{effect}</td><td>{subject}</td><td>{scope}</td><td>{delete}</td></tr>"##,
            id = escape(&rule.id),
            action = escape(&rule.action),
            effect = effect_badge(&rule.effect),
            subject = policy_subject_label(rule),
            scope = describe_condition(&rule.scope, &organizations),
        );
    }

    let pending_html = pending.as_ref().map_or_else(String::new, |change| {
        let op_id = change.operation_id;
        let actions = if session.role == Role::Security {
            format!(
                r##"<form method="post" action="/console/policies/{op_id}/approve" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input name="decision_reason" maxlength="500" placeholder="复核意见" aria-label="复核意见"><button class="btn btn-primary sm" type="submit">批准并发布</button><button class="btn outline-danger sm" type="submit" formaction="/console/policies/{op_id}/reject">拒绝</button></form>"##,
                csrf = escape(&csrf)
            )
        } else if change.requester_id == session.person_id {
            format!(
                r##"<form method="post" action="/console/policies/{op_id}/withdraw" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><button class="btn secondary sm" type="submit">撤回</button></form>"##,
                csrf = escape(&csrf)
            )
        } else {
            String::new()
        };
        format!(
            r##"<div class="callout amber"><div class="callout-head"><span class="badge">待复核</span><span class="meta">策略发布 · op {op_short}</span></div><strong>{app} 策略发布申请</strong><p>申请发布应用 <code>{app}</code> 的策略草稿，由 <code>{requester}</code> 发起。{reason}</p>{actions}</div>"##,
            op_short = &op_id.to_string()[..8],
            app = escape(&change.application_id),
            requester = escape(&change.requester_username),
            reason = if change.reason.is_empty() {
                String::new()
            } else {
                format!("理由：{}", escape(&change.reason))
            },
        )
    });

    let mut action_opts = String::from(r##"<option value="">请选择动作</option>"##);
    for action in &actions {
        let _ = write!(
            action_opts,
            r##"<option value="{action}">{action}</option>"##,
            action = escape(action)
        );
    }
    let mut org_opts = String::from(r##"<option value="">仅“指定机构”时选择</option>"##);
    for (id, name) in &organizations {
        let _ = write!(
            org_opts,
            r##"<option value="{id}">{name}</option>"##,
            id = id,
            name = escape(name)
        );
    }
    let application_id = selected.clone().unwrap_or_default();

    let review_hint = if session.role == Role::System {
        String::new()
    } else {
        r##"<section class="card side-card" aria-labelledby="policy-review-title"><header class="card-head"><h2 id="policy-review-title">发布复核</h2></header><div class="card-body"><p class="hint">策略草稿仅系统管理员可编辑。待复核的发布申请显示在本页，由安全管理员批准或拒绝。</p></div></section>"##.to_owned()
    };
    let dialogs = if session.role == Role::System {
        format!(
            r##"<dialog class="card form-card modal wide" id="edit-policy" aria-labelledby="edit-policy-title"><header class="card-head"><h2 id="edit-policy-title">编辑草稿规则</h2><span class="badge">草稿</span></header><div class="card-body">
                <form class="form-stack" method="post" action="/console/policies/rules"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="application_id" value="{app}">
                  <div class="form-grid">
                    <div class="field"><label for="policy-id">规则标识</label><input id="policy-id" name="id" maxlength="100" placeholder="例如 contractor-deny" required></div>
                    <div class="field"><label for="policy-action">动作</label><select id="policy-action" name="action" required>{action_opts}</select></div>
                  </div>
                  <div class="field"><span class="lbl">效果</span>
                    <div class="segmented">
                      <label><input type="radio" name="effect" value="allow" checked><span>允许 allow</span></label>
                      <label><input type="radio" name="effect" value="deny"><span>明确禁止 deny</span></label>
                    </div>
                  </div>
                  <div class="form-grid">
                    <div class="field"><label for="policy-subject">主体范围</label><select id="policy-subject" name="subject_kind"><option value="all">全部人员</option><option value="organization">指定机构（含下级）</option><option value="service">服务身份</option></select></div>
                    <div class="field"><label for="policy-org">主体机构</label><select id="policy-org" name="organization_id">{org_opts}</select></div>
                    <div class="field"><label for="policy-condition-attr">条件属性</label><input id="policy-condition-attr" name="condition_attribute" maxlength="100" placeholder="例如 active_member 或 id"></div>
                    <div class="field"><label for="policy-condition-op">比较方式</label><select id="policy-condition-op" name="condition_op"><option value="eq">等于（eq）</option><option value="in">属于集合（in）</option><option value="eq_subject">等于当前主体（eq_subject）</option></select></div>
                    <div class="field full"><label for="policy-condition-value">比较值</label><input id="policy-condition-value" name="condition_value" maxlength="250" placeholder="in 用逗号分隔；eq_subject 可留空"></div>
                  </div>
                  <details class="advanced"><summary>高级：自定义条件 JSON（可选，填写后覆盖上方条件）</summary><label class="sr-only" for="policy-condition">条件 JSON</label><textarea id="policy-condition" name="condition" rows="4" spellcheck="false" placeholder='{{"all": [{{"op": "eq", "attribute": "id", "value": "ws-alpha"}}]}}'></textarea></details>
                  <div class="actions"><button class="btn btn-primary" type="submit">保存草稿</button><button class="btn ghost sm" type="reset">重置更改</button></div>
                </form>
              </div></dialog>
              <dialog class="card form-card modal" id="publish-policy" aria-labelledby="publish-policy-title"><header class="card-head"><h2 id="publish-policy-title">发布策略草稿</h2><span class="meta">安全管理员复核</span></header><div class="card-body">
                <form class="form-stack" method="post" action="/console/policies/publish"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="application_id" value="{app}">
                  <div class="field"><label for="policy-reason">申请理由</label><input id="policy-reason" name="reason" maxlength="500" placeholder="例如 限制外部协作人员读取归档工作区"></div>
                  <button class="btn btn-primary full" type="submit">提交策略发布申请 <span aria-hidden="true">→</span></button>
                  <p class="hint">提交后由安全管理员复核；复核通过后鉴权立即按新版本判定。</p>
                </form>
              </div></dialog>"##,
            csrf = escape(&csrf),
            app = escape(&application_id),
            action_opts = action_opts,
            org_opts = org_opts,
        )
    } else {
        String::new()
    };

    let _ = write!(
        body,
        r##"<div class="single-col"><section class="card list-card" aria-labelledby="published-title"><header class="card-head"><h2 id="published-title">当前生效策略</h2><span class="meta">v{version} &nbsp;·&nbsp; {} 条规则</span></header><div class="table-wrap"><table class="tbl"><thead><tr><th scope="col">规则标识</th><th scope="col">动作</th><th scope="col">效果</th><th scope="col">主体范围</th><th scope="col">资源条件</th></tr></thead><tbody>{published_rows}</tbody></table></div></section>
          <section class="card list-card" aria-labelledby="diff-title"><header class="card-head"><h2 id="diff-title">草稿与生效版本差异</h2><span class="meta">{} 项变更</span></header><div class="list-scroll card-scroll"><div class="diff-list">{diff_items}</div>{draft_detail}</div></section>
          {pending_html}{review_hint}</div>{dialogs}"##,
        published.len(),
        diffs.len(),
        published_rows = published_rows,
        diff_items = diff_items,
        draft_detail = if draft.is_empty() {
            String::new()
        } else {
            format!(
                r##"<details class="draft-details"><summary>草稿明细（{} 条）</summary><div class="table-wrap"><table class="tbl"><thead><tr><th scope="col">规则</th><th scope="col">动作</th><th scope="col">效果</th><th scope="col">主体</th><th scope="col">条件</th><th scope="col">操作</th></tr></thead><tbody>{draft_rows}</tbody></table></div></details>"##,
                draft.len()
            )
        },
        pending_html = pending_html,
        review_hint = review_hint,
        dialogs = dialogs,
    );

    shell(
        session,
        true,
        "/console/policies",
        "08 / POLICY",
        "策略管理",
        "按主体与资源条件编写策略草稿；明确禁止优先于任何允许，发布后立即生效。",
        if session.role == Role::System {
            r##"<a class="btn secondary" href="#edit-policy">编辑草稿规则</a><a class="btn btn-primary" href="#publish-policy">发布策略草稿</a>"##
        } else {
            ""
        },
        &body,
    )
}

/* ============================== Roles & groups ============================== */

#[allow(clippy::too_many_arguments)]
pub(super) fn roles(
    session: &Session,
    groups: Vec<GroupRow>,
    roles: Vec<RoleRow>,
    grants: Vec<GrantRow>,
    pending: Option<GrantChangeRow>,
    applications: Vec<String>,
    people: Vec<String>,
    organizations: Vec<(Uuid, String)>,
    notice: Option<&str>,
    pager: &Pager,
) -> String {
    let csrf = session.csrf();
    let mut body = render_notice(notice, false);
    let pending_count = if pending.is_some() { 1 } else { 0 };
    let _ = write!(
        body,
        r##"<div class="tab-row"><nav class="tabs app-tabs" aria-label="角色视图"><span class="tab" aria-current="page">业务角色 <span class="tab-count">{}</span></span><span class="tab">群组 <span class="tab-count">{}</span></span><span class="tab">角色授予 <span class="tab-count">{}</span></span><span class="tab">待复核 <span class="tab-count">{}</span></span></nav><span class="tab-row-meta">{}</span></div>"##,
        roles.len(),
        groups.len(),
        grants.len(),
        pending_count,
        if pending_count > 0 {
            format!("{pending_count} 项授予待复核")
        } else {
            String::new()
        },
    );

    let mut role_cards = String::new();
    for role in &roles {
        let grant_count = grants
            .iter()
            .filter(|grant| grant.application_id == role.application_id && grant.role_id == role.id)
            .count();
        let scope_tag = if role.scopes.is_empty() {
            r##"<span class="tag">仅集团可分配</span>"##.to_owned()
        } else {
            format!(
                r##"<span class="tag ok">可分配机构 {} 个</span>"##,
                role.scopes.len()
            )
        };
        let mut rules = String::new();
        if role.rules.is_empty() {
            rules.push_str(r##"<div class="table-empty">暂无规则。</div>"##);
        } else {
            for (rule_id, action, effect, scope_raw) in &role.rules {
                let scope_text = serde_json::from_str::<Condition>(scope_raw)
                    .map(|condition| describe_condition(&condition, &organizations))
                    .unwrap_or_else(|_| escape(scope_raw));
                let delete = if session.role == Role::System {
                    format!(
                        r##"<form method="post" action="/console/roles/rules/{rule_id}/delete" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><button class="btn outline-danger xs" type="submit">删除</button></form>"##
                    )
                } else {
                    String::new()
                };
                let _ = write!(
                    rules,
                    r##"<div class="role-rule-row"><span class="action"><code>{action}</code></span><span>{effect}</span><span class="scope">{scope_text}</span>{delete}</div>"##,
                    action = escape(action),
                    effect = effect_badge(effect),
                    delete = delete,
                );
            }
        }
        let _ = write!(
            role_cards,
            r##"<article class="card role-business"><div class="role-business-head"><div class="tag-stack"><span class="tag">{app}</span><span class="tag">{role_id}</span>{scope_tag}</div><div class="role-business-title"><h3>{name}</h3><span class="meta">生效授予 {grant_count}</span></div></div><div class="role-rules">{rules}</div><div class="role-business-foot"><span>规则 {rule_count}</span><span>可分配范围：{scope_text}</span></div></article>"##,
            app = escape(&role.application_id),
            role_id = escape(&role.id),
            scope_tag = scope_tag,
            name = escape(&role.name),
            rules = rules,
            rule_count = role.rules.len(),
            scope_text = if role.scopes.is_empty() {
                "仅集团".to_owned()
            } else {
                escape(&role.scopes.join("、"))
            },
        );
    }
    if role_cards.is_empty() {
        role_cards.push_str(r##"<div class="card"><div class="table-empty">当前没有业务角色。请点击右上角「创建角色」创建角色并配置规则。</div></div>"##);
    }

    let mut group_rows = String::new();
    for group in &groups {
        let mut avatars = String::new();
        for member in group.members.iter().take(3) {
            let _ = write!(
                avatars,
                r##"<span class="avatar sm" aria-hidden="true">{}</span>"##,
                escape(&avatar_initial(member))
            );
        }
        let group_grants = grants
            .iter()
            .filter(|grant| grant.subject == group.name)
            .count();
        let _ = write!(
            group_rows,
            r##"<div class="group-row"><div class="group-main"><strong>{name}</strong><small>{members} 位成员 &nbsp;·&nbsp; {grants} 项授予</small></div><span class="avatar-stack" aria-hidden="true">{avatars}</span><a class="text-link" href="#group-members" aria-label="管理 {name} 成员">→</a></div>"##,
            name = escape(&group.name),
            members = group.members.len(),
            grants = group_grants,
            avatars = avatars,
        );
    }
    if group_rows.is_empty() {
        group_rows.push_str(r##"<div class="table-empty">当前没有群组。</div>"##);
    }

    let mut grant_rows = String::new();
    for grant in &grants {
        let revoke = format!(
            r##"<form method="post" action="/console/roles/grants/{id}/revoke" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><label class="inline-confirm"><input type="checkbox" name="confirm" value="yes" required><span>确认</span></label><button class="btn outline-danger xs" type="submit">撤销</button></form>"##,
            id = grant.id,
            csrf = escape(&csrf),
        );
        let _ = write!(
            grant_rows,
            r##"<div class="grant-row"><div><strong>{subject}</strong><small>{role} @ {app}<br>{scope} · {expiry}</small></div><div class="grant-actions">{revoke}</div></div>"##,
            subject = escape(&grant.subject),
            role = escape(&grant.role_id),
            app = escape(&grant.application_id),
            scope = escape(&grant.scope),
            expiry = escape(grant.expires_on.as_deref().unwrap_or("长期")),
        );
    }
    if grant_rows.is_empty() {
        grant_rows.push_str(r##"<div class="table-empty">当前没有生效的角色授予。</div>"##);
    }

    let pending_html = pending.as_ref().map_or_else(String::new, |change| {
        let op_id = change.operation_id;
        let actions = if session.role == Role::Security {
            format!(
                r##"<form method="post" action="/console/roles/grants/{op_id}/approve" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input name="decision_reason" maxlength="500" placeholder="复核意见" aria-label="复核意见"><button class="btn btn-primary sm" type="submit">批准</button><button class="btn outline-danger sm" type="submit" formaction="/console/roles/grants/{op_id}/reject">拒绝</button></form>"##,
                csrf = escape(&csrf)
            )
        } else if change.requester_id == session.person_id {
            format!(
                r##"<form method="post" action="/console/roles/grants/{op_id}/withdraw" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><button class="btn secondary sm" type="submit">撤回</button></form>"##,
                csrf = escape(&csrf)
            )
        } else {
            String::new()
        };
        format!(
            r##"<div class="callout amber pending-grant"><div class="callout-head"><span class="badge">待复核 · 角色授予</span><span class="meta">op {op_short}</span></div><strong>{role} → {subject}</strong><p><code>{app}</code> 的角色 <code>{role_id}</code> 授予 {subject}，由 <code>{requester}</code> 发起。{reason}</p>{actions}</div>"##,
            op_short = &op_id.to_string()[..8],
            role = escape(&change.role_id),
            subject = escape(&change.subject),
            app = escape(&change.application_id),
            role_id = escape(&change.role_id),
            requester = escape(&change.requester),
            reason = if change.reason.is_empty() {
                String::new()
            } else {
                format!("理由：{}", escape(&change.reason))
            },
        )
    });

    let mut forms = String::new();
    if session.role == Role::System {
        let mut app_opts = String::from(r##"<option value="">请选择应用</option>"##);
        for app in &applications {
            let _ = write!(app_opts, r##"<option value="{app}">{app}</option>"##);
        }
        let mut group_opts = String::from(r##"<option value="">请选择群组</option>"##);
        for group in &groups {
            let _ = write!(
                group_opts,
                r##"<option value="{id}">{name}</option>"##,
                id = group.id,
                name = escape(&group.name)
            );
        }
        let mut people_opts = String::from(r##"<option value="">请选择人员</option>"##);
        for person in &people {
            let _ = write!(
                people_opts,
                r##"<option value="{person}">{person}</option>"##
            );
        }
        let mut org_opts = String::from(r##"<option value="">集团</option>"##);
        for (id, name) in &organizations {
            let _ = write!(
                org_opts,
                r##"<option value="{id}">{name}</option>"##,
                id = id,
                name = escape(name)
            );
        }
        let _ = write!(
            forms,
            r##"<dialog class="card form-card modal" id="group-create" aria-labelledby="group-form-title"><header class="card-head"><h2 id="group-form-title">创建群组</h2></header><div class="card-body">
              <form class="form-stack" method="post" action="/console/roles/groups"><input type="hidden" name="csrf" value="{csrf}"><div class="field"><label for="group-name">群组名称</label><input id="group-name" name="name" maxlength="100" required></div><button class="btn btn-primary full" type="submit">创建群组</button></form>
            </div></dialog>
            <dialog class="card form-card modal" id="group-members" aria-labelledby="members-title"><header class="card-head"><h2 id="members-title">管理群组成员</h2></header><div class="card-body">
              <form class="form-stack" method="post" action="/console/roles/members"><input type="hidden" name="csrf" value="{csrf}"><div class="field"><label for="member-group">群组</label><select id="member-group" name="group_id" required>{group_opts}</select></div><div class="field"><label for="member-person">成员</label><select id="member-person" name="username" required>{people_opts}</select></div><button class="btn btn-primary full" type="submit">添加成员</button></form>
              <hr class="rule">
              <form class="form-stack" method="post" action="/console/roles/members/remove"><input type="hidden" name="csrf" value="{csrf}"><div class="field"><label for="remove-group">群组</label><select id="remove-group" name="group_id" required>{group_opts}</select></div><div class="field"><label for="remove-person">成员标识</label><input id="remove-person" name="username" maxlength="100" required></div><button class="btn outline-danger full" type="submit">移除成员</button></form>
            </div></dialog>
            <dialog class="card form-card modal wide" id="role-create" aria-labelledby="role-form-title"><header class="card-head"><h2 id="role-form-title">创建角色并添加规则</h2></header><div class="card-body">
              <form class="form-stack" method="post" action="/console/roles/business"><input type="hidden" name="csrf" value="{csrf}"><div class="field"><label for="role-app">应用</label><select id="role-app" name="application_id" required>{app_opts}</select></div><div class="field"><label for="role-id">角色标识</label><input id="role-id" name="id" maxlength="100" placeholder="例如 analyst" required></div><div class="field"><label for="role-name">角色名称</label><input id="role-name" name="name" maxlength="100" required></div><button class="btn btn-primary full" type="submit">创建角色</button></form>
              <hr class="rule">
              <form class="form-stack" method="post" action="/console/roles/rules"><input type="hidden" name="csrf" value="{csrf}"><div class="form-grid"><div class="field"><label for="rule-app">应用</label><input id="rule-app" name="application_id" maxlength="100" required></div><div class="field"><label for="rule-role">角色标识</label><input id="rule-role" name="role_id" maxlength="100" required></div><div class="field"><label for="rule-action">动作</label><input id="rule-action" name="action" maxlength="100" placeholder="能力清单登记的动作" required></div><div class="field"><label for="rule-effect">效果</label><select id="rule-effect" name="effect"><option value="allow">允许</option><option value="deny">明确禁止</option></select></div></div><div class="field"><label for="rule-condition">条件 JSON</label><textarea id="rule-condition" name="condition" rows="4" spellcheck="false" required placeholder='{{"all": [{{"op": "eq", "attribute": "<attribute>", "value": "<value>"}}]}}'></textarea></div><button class="btn btn-primary full" type="submit">添加规则</button></form>
            </div></dialog>
            <dialog class="card form-card modal" id="role-scope" aria-labelledby="scope-form-title"><header class="card-head"><h2 id="scope-form-title">开放角色给机构分配</h2></header><div class="card-body">
              <p class="hint">只有被开放的机构才能为该角色发起授予；授予仍需集团安全管理员复核。</p>
              <form class="form-stack" method="post" action="/console/roles/scopes"><input type="hidden" name="csrf" value="{csrf}"><div class="field"><label for="open-app">应用</label><input id="open-app" name="application_id" maxlength="100" required></div><div class="field"><label for="open-role">角色标识</label><input id="open-role" name="role_id" maxlength="100" required></div><div class="field"><label for="open-org">机构</label><select id="open-org" name="organization_id" required>{org_opts}</select></div><button class="btn btn-primary full" type="submit">开放</button></form>
              <hr class="rule">
              <form class="form-stack" method="post" action="/console/roles/scopes/close"><input type="hidden" name="csrf" value="{csrf}"><div class="field"><label for="close-app">应用</label><input id="close-app" name="application_id" maxlength="100" required></div><div class="field"><label for="close-role">角色标识</label><input id="close-role" name="role_id" maxlength="100" required></div><div class="field"><label for="close-org">机构</label><select id="close-org" name="organization_id" required>{org_opts}</select></div><button class="btn secondary full" type="submit">收回</button></form>
            </div></dialog>
            <dialog class="card form-card modal wide" id="grant-create" aria-labelledby="grant-form-title"><header class="card-head"><h2 id="grant-form-title">发起角色授予申请</h2></header><div class="card-body">
              <p class="hint">提交后由集团安全管理员复核；授予可限定机构范围与有效期，群组成员必须在授予范围内。</p>
              <form class="form-stack" method="post" action="/console/roles/grants"><input type="hidden" name="csrf" value="{csrf}">
                <div class="form-grid"><div class="field"><label for="grant-app-input">应用</label><input id="grant-app-input" name="application_id" maxlength="100" required></div><div class="field"><label for="grant-role-input">角色标识</label><input id="grant-role-input" name="role_id" maxlength="100" required></div><div class="field"><label for="grant-subject-kind">对象类型</label><select id="grant-subject-kind" name="subject_kind"><option value="person">人员</option><option value="group">群组</option></select></div><div class="field"><label for="grant-person-id">人员标识</label><input id="grant-person-id" name="person_id" maxlength="100" placeholder="人员 UUID"></div><div class="field"><label for="grant-group-id">群组</label><select id="grant-group-id" name="group_id"><option value="">仅授予群组时选择</option>{group_opts_plain}</select></div><div class="field"><label for="grant-org-id">机构范围</label><select id="grant-org-id" name="organization_id">{org_opts}</select></div><div class="field"><label for="grant-expires">有效期至</label><input id="grant-expires" name="expires_on" type="date"></div><div class="field"><label for="grant-reason">申请理由</label><input id="grant-reason" name="reason" maxlength="500"></div></div>
                <button class="btn btn-primary full" type="submit">提交复核</button>
              </form>
            </div></dialog>"##,
            csrf = escape(&csrf),
            app_opts = app_opts,
            group_opts = group_opts,
            people_opts = if people.is_empty() {
                r##"<option value="">暂无可用人员</option>"##.to_owned()
            } else {
                people_opts
            },
            org_opts = org_opts,
            group_opts_plain = {
                let mut out = String::new();
                for group in &groups {
                    let _ = write!(
                        out,
                        r##"<option value="{id}">{name}</option>"##,
                        id = group.id,
                        name = escape(&group.name)
                    );
                }
                out
            },
        );
    }

    let _ = write!(
        body,
        r##"<div class="two-col"><div class="stack"><div class="role-list">{role_cards}</div></div><div class="stack">
          <section class="card side-card" aria-labelledby="groups-title"><header class="card-head"><h2 id="groups-title">群组</h2><span class="meta">{} 个 &nbsp;·&nbsp; {} 位成员</span></header><div class="group-list">{group_rows}</div><div class="card-foot-link"><a class="text-link" href="#group-create">＋ 创建群组</a><a class="text-link" href="#group-members">管理成员</a></div></section>
          <section class="card side-card" id="grants-list" aria-labelledby="grants-title"><header class="card-head"><h2 id="grants-title">角色授予</h2><span class="meta">{} 条生效</span></header><div class="grant-list">{grant_rows}</div>{pending_html}<div class="card-foot-link"><a class="text-link" href="#grant-create">查看全部授予 &nbsp;→</a></div></section>
        </div></div>{forms}"##,
        groups.len(),
        groups
            .iter()
            .map(|group| group.members.len())
            .sum::<usize>(),
        grants.len(),
        role_cards = role_cards,
        group_rows = group_rows,
        grant_rows = grant_rows,
        pending_html = pending_html,
        forms = forms,
    );
    let _ = pager;

    shell(
        session,
        true,
        "/console/roles",
        "09 / ROLES & GROUPS",
        "角色与群组",
        "把权限组织成可授予、可限定范围、可撤销的业务角色与群组。",
        if session.role == Role::System {
            r##"<a class="btn secondary" href="#group-create">创建群组</a><a class="btn secondary" href="#role-scope">开放角色</a><a class="btn btn-primary" href="#role-create">创建角色</a>"##
        } else {
            ""
        },
        &body,
    )
}

/* ============================== Capabilities ============================== */

#[allow(clippy::too_many_arguments)]
pub(super) fn capabilities(session: &Session, data: &CapabilityViewData) -> String {
    let editable = session.role == Role::System;
    let csrf = session.csrf();
    let applications = &data.applications;
    let selected = data.selected.clone();
    let version = data.version;
    let manifest = &data.manifest;
    let published_at = &data.published_at;
    let warnings = &data.warnings;
    let history = &data.history;
    let organizations = &data.organizations;
    let initial_mode = if data.initial_mode == "json" {
        "json"
    } else {
        "form"
    };
    let initial_manifest = &data.initial_manifest;
    let application_id = selected.clone().unwrap_or_default();

    let mut body = render_notice(data.notice.as_deref(), false);
    body.push_str(r##"<div class="tab-row"><nav class="tabs app-tabs" aria-label="应用选择">"##);
    for app_id in applications {
        let current = if selected.as_deref() == Some(app_id.as_str()) {
            r##" aria-current="page""##
        } else {
            ""
        };
        let _ = write!(
            body,
            r##"<a class="tab" href="/console/capabilities?application_id={}"{current}>{}</a>"##,
            encode_query(app_id),
            escape(app_id)
        );
    }
    let version_meta = if version == 0 {
        "未发布 &nbsp;·&nbsp; 发布前无法判定".to_owned()
    } else {
        format!(
            "生效版本 v{} &nbsp;·&nbsp; {} UTC",
            version,
            escape(published_at)
        )
    };
    let _ = write!(
        body,
        r##"</nav><span class="tab-row-meta">{}</span></div>"##,
        version_meta
    );

    let editable_attr = if editable { "1" } else { "0" };
    let form_selected = initial_mode == "form";
    let form_hidden = if form_selected { "" } else { " hidden" };
    let json_hidden = if form_selected { " hidden" } else { "" };
    let form_selected_attr = if form_selected { "true" } else { "false" };
    let json_selected_attr = if form_selected { "false" } else { "true" };
    let form_tabindex = if form_selected { "0" } else { "-1" };
    let json_tabindex = if form_selected { "-1" } else { "0" };
    let readonly_attr = if editable { "" } else { " readonly" };

    let mut editor_calls = String::new();
    if let Some(message) = &data.editor_error {
        let _ = write!(
            editor_calls,
            r##"<div class="callout cap-callout danger" role="alert"><strong>发布未完成</strong><p>{}</p></div>"##,
            escape(message)
        );
    }
    if !warnings.is_empty() {
        let mut out =
            String::from(r##"<div class="callout cap-callout amber"><strong>校验与提醒</strong>"##);
        for warning in warnings {
            let _ = write!(out, "<p>{}</p>", escape(warning));
        }
        out.push_str("</div>");
        editor_calls.push_str(&out);
    }

    let initial_counts = format!(
        "{} 个动作 · {} 个资源类型 · {} 个菜单目标 · {} 个菜单项",
        manifest.actions.len(),
        manifest.resource_types.len(),
        manifest.menu_targets.len(),
        manifest.menu_items.len(),
    );
    let organizations_json =
        serde_json::to_string(organizations).unwrap_or_else(|_| "[]".to_owned());
    let publish_block = if editable {
        format!(
            r##"<div class="cap-publish">
              <div class="cap-publish-row"><div class="field"><label for="cap-reason">发布说明</label><input id="cap-reason" name="reason" maxlength="500" value="{}" placeholder="例如 登记任务读取动作 task.read"></div><button class="btn btn-primary" id="cap-publish-btn" type="submit">发布新版本</button></div>
              <p class="hint">应用必须先发布能力清单才能进行判定、授权与菜单读取；发布后判定按登记的动作与资源事实校验。</p>
            </div>"##,
            escape(&data.reason)
        )
    } else {
        r##"<div class="cap-publish cap-publish-readonly"><p class="hint">只读视图：能力清单由系统管理员发布；可切换表单或 JSON 查看当前内容。</p></div>"##.to_owned()
    };

    let main_card = format!(
        r##"<section class="card cap-card" id="cap-editor" data-cap-editor data-cap-editable="{editable_attr}" data-cap-initial-mode="{initial_mode}" aria-labelledby="cap-title">
          <header class="cap-card-head">
            <div class="cap-card-title"><h2 id="cap-title">能力清单</h2><p class="meta">{app} &nbsp;·&nbsp; 表单与 JSON 实时同步 · 自动校验</p></div>
            <div class="cap-mode-switch" role="tablist" aria-label="编辑方式">
              <button type="button" class="cap-mode-btn" role="tab" id="cap-tab-form" aria-controls="cap-panel-form" aria-selected="{form_selected_attr}" tabindex="{form_tabindex}" data-cap-mode="form">表单</button>
              <button type="button" class="cap-mode-btn" role="tab" id="cap-tab-json" aria-controls="cap-panel-json" aria-selected="{json_selected_attr}" tabindex="{json_tabindex}" data-cap-mode="json">JSON</button>
            </div>
          </header>
          {editor_calls}
          <div id="cap-banner" class="cap-banner" role="alert" hidden></div>
          <textarea id="cap-organizations" class="cap-data" hidden aria-hidden="true">{organizations_json}</textarea>
          <form id="cap-publish-form" method="post" action="/console/capabilities/publish" novalidate>
            <input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="application_id" value="{app}"><input type="hidden" id="cap-editor-mode" name="editor_mode" value="{initial_mode}">
            <div id="cap-panel-form" class="cap-panel" role="tabpanel" aria-labelledby="cap-tab-form"{form_hidden}><div id="cap-form-root" class="cap-form-root"></div></div>
            <div id="cap-panel-json" class="cap-panel" role="tabpanel" aria-labelledby="cap-tab-json"{json_hidden}>
              <div class="code-panel cap-code-panel"><textarea id="cap-manifest" class="code-input cap-code" name="manifest" spellcheck="false" aria-label="能力清单 JSON"{readonly_attr}>{initial_manifest}</textarea></div>
              <p id="cap-json-error" class="cap-json-error" role="alert" hidden></p>
            </div>
            <div class="cap-statusbar">
              <div id="cap-status" class="cap-status"><span class="cap-state ok">清单已就绪</span><span class="cap-counts">{initial_counts}</span></div>
              <div id="cap-issues" class="cap-issues" hidden></div>
            </div>
            {publish_block}
          </form>
        </section>"##,
        app = escape(&application_id),
        csrf = escape(&csrf),
        initial_manifest = escape(initial_manifest),
        initial_counts = escape(&initial_counts),
        organizations_json = escape(&organizations_json),
    );

    let mut action_chips = String::new();
    for action in &manifest.actions {
        let _ = write!(
            action_chips,
            r##"<span class="tag">{}</span>"##,
            escape(&action.id)
        );
    }
    if action_chips.is_empty() {
        action_chips.push_str(r##"<span class="hint">尚未登记动作</span>"##);
    }
    let mut target_rows = String::new();
    for target in &manifest.menu_targets {
        let _ = write!(
            target_rows,
            r##"<span class="tag mono">{}</span>"##,
            escape(&target.page)
        );
    }
    if target_rows.is_empty() {
        target_rows.push_str(r##"<span class="hint">尚未登记菜单目标</span>"##);
    }

    let mut check_rows = String::new();
    let checks = [
        (
            version > 0 && warnings.is_empty(),
            if version > 0 {
                "清单结构校验通过"
            } else {
                "尚未发布能力清单"
            },
            if version > 0 {
                format!("清单已发布，版本 v{version}")
            } else {
                "尚未发布，判定、授权与菜单读取不可用".to_owned()
            },
        ),
        (
            !manifest.actions.is_empty(),
            "动作与资源类型声明",
            format!(
                "{} 个动作，{} 个资源类型",
                manifest.actions.len(),
                manifest.resource_types.len()
            ),
        ),
        (
            !manifest.menu_targets.is_empty() || manifest.menu_items.is_empty(),
            "菜单目标登记",
            format!(
                "{} 个目标页面，{} 个应用菜单项",
                manifest.menu_targets.len(),
                manifest.menu_items.len()
            ),
        ),
    ];
    for (ok, title, detail) in checks {
        let _ = write!(
            check_rows,
            r##"<div class="check-row"><span class="check-mark{}" aria-hidden="true">{}</span><div><strong>{}</strong><small>{}</small></div></div>"##,
            if ok { "" } else { " warn" },
            if ok { "✓" } else { "!" },
            escape(title),
            escape(&detail),
        );
    }

    let mut history_rows = String::new();
    for (index, row) in history.iter().enumerate() {
        let _ = write!(
            history_rows,
            r##"<div class="history-row"><span class="ver">v{ver}</span><div><strong>{by}</strong><small>{at} UTC</small></div>{badge}</div>"##,
            ver = row.version,
            by = escape(&row.published_by),
            at = escape(&row.published_at),
            badge = if index == 0 && version == row.version {
                badge("ok", "当前")
            } else {
                String::new()
            },
        );
    }
    if history_rows.is_empty() {
        history_rows.push_str(r##"<div class="table-empty">该应用尚未发布过能力清单。</div>"##);
    }

    let mut structure = String::new();
    for resource in &manifest.resource_types {
        for attribute in &resource.attributes {
            let _ = write!(
                structure,
                r##"<tr><td><code class="code-inline">{}</code></td><td><code class="code-inline">{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>"##,
                escape(&resource.id),
                escape(&attribute.name),
                escape(&attribute.kind),
                escape(&attribute.source),
                if attribute.nullable { "是" } else { "否" },
            );
        }
    }
    if structure.is_empty() {
        structure.push_str(r##"<tr><td colspan="5"><div class="table-empty">清单未登记资源类型与属性。</div></td></tr>"##);
    }

    let mut action_rows = String::new();
    for action in &manifest.actions {
        let pushdown = match &action.pushdown {
            Some(pushdown) => format!(
                "{}（{}）",
                escape(&pushdown.attributes.join("、")),
                escape(&pushdown.ops.join("、"))
            ),
            None => "未声明（列表授权走候选判定）".to_owned(),
        };
        let _ = write!(
            action_rows,
            r##"<tr><td><code class="code-inline">{}</code></td><td><code class="code-inline">{}</code></td><td>{}</td></tr>"##,
            escape(&action.id),
            escape(&action.resource_type),
            pushdown,
        );
    }
    if action_rows.is_empty() {
        action_rows.push_str(
            r##"<tr><td colspan="3"><div class="table-empty">清单未登记动作。</div></td></tr>"##,
        );
    }

    let _ = write!(
        body,
        r##"<div class="two-col"><div class="stack">{main_card}
          <details class="draft-details" style-placeholder><summary>查看当前生效清单的结构化摘要（动作、资源属性与下推能力）</summary>
            <div class="table-wrap" style-placeholder><table class="tbl"><thead><tr><th scope="col">动作</th><th scope="col">资源类型</th><th scope="col">下推能力（可选）</th></tr></thead><tbody>{action_rows}</tbody></table></div>
            <div class="table-wrap" style-placeholder><table class="tbl"><thead><tr><th scope="col">资源类型</th><th scope="col">属性</th><th scope="col">类型</th><th scope="col">来源</th><th scope="col">可空</th></tr></thead><tbody>{structure}</tbody></table></div>
          </details>
        </div><div class="stack">
          <section class="card side-card" aria-labelledby="summary-title"><header class="card-head"><h2 id="summary-title">当前生效摘要</h2><span class="meta">v{version}</span></header>
            <div class="summary-stats"><div class="summary-stat"><strong>{action_count}</strong><span>动作</span></div><div class="summary-stat"><strong>{type_count}</strong><span>资源类型</span></div><div class="summary-stat"><strong>{target_count}</strong><span>菜单目标</span></div></div>
            <div class="summary-section"><h3>已登记动作</h3><div class="chips">{action_chips}</div></div>
            <div class="summary-section"><h3>菜单目标</h3><div class="chips">{target_rows}</div></div>
          </section>
          <section class="card side-card" aria-labelledby="checks-title"><header class="card-head"><h2 id="checks-title">校验与提醒</h2></header><div class="check-panel">{check_rows}</div><p class="side-note">未发布清单的应用不提供内置兜底，判定、授权与菜单读取均不可用。</p></section>
          <section class="card side-card" aria-labelledby="history-title"><header class="card-head"><h2 id="history-title">发布历史</h2><span class="meta">{history_len} 个版本</span></header><div class="history-list">{history_rows}</div></section>
        </div></div>"##,
        main_card = main_card,
        action_rows = action_rows,
        structure = structure,
        version = version,
        action_count = manifest.actions.len(),
        type_count = manifest.resource_types.len(),
        target_count = manifest.menu_targets.len(),
        action_chips = action_chips,
        target_rows = target_rows,
        check_rows = check_rows,
        history_len = history.len(),
        history_rows = history_rows,
    );
    body = body.replace(" style-placeholder", "");
    shell(
        session,
        true,
        "/console/capabilities",
        "10 / CAPABILITY MANIFEST",
        "接入能力",
        "登记应用暴露的动作、资源属性、可选下推能力与菜单目标；发布后判定按清单校验。",
        "",
        &body,
    )
}

/* ============================== Managed operations ============================== */

fn operation_status_label(status: &str) -> &'static str {
    match status {
        "pending" => "待复核",
        "approved" => "已批准待执行",
        "executing" => "执行中",
        "applied" => "已执行",
        "failed" => "执行失败",
        "rejected" => "已拒绝",
        "withdrawn" => "已撤回",
        _ => "全部",
    }
}

fn operation_status_badge(status: &str) -> String {
    let (class, label) = match status {
        "pending" => ("", "待复核"),
        "approved" => ("muted", "已批准待执行"),
        "executing" => ("muted", "执行中"),
        "applied" => ("ok", "已执行"),
        "failed" | "rejected" => ("danger", operation_status_label(status)),
        "withdrawn" => ("muted", "已撤回"),
        _ => ("muted", operation_status_label(status)),
    };
    badge(class, label)
}

pub(super) fn operations(
    session: &Session,
    active_status: &str,
    counts: &[(String, i64)],
    rows: Vec<OperationRow>,
    notice: Option<&str>,
    pager: &Pager,
) -> String {
    let csrf = session.csrf();
    let mut body = render_notice(notice, false);
    let total: i64 = counts.iter().map(|(_, count)| *count).sum();
    let count_of = |key: &str| -> i64 {
        if key == "all" {
            total
        } else {
            counts
                .iter()
                .find(|(status, _)| status == key)
                .map(|(_, count)| *count)
                .unwrap_or(0)
        }
    };
    body.push_str(r##"<nav class="tabs" aria-label="受管操作状态筛选">"##);
    for key in [
        "all",
        "pending",
        "approved",
        "executing",
        "applied",
        "failed",
        "rejected",
        "withdrawn",
    ] {
        let current = if key == active_status {
            r##" aria-current="page""##
        } else {
            ""
        };
        let _ = write!(
            body,
            r##"<a class="tab" href="/console/operations?status={key}"{current}>{} <span class="tab-count">{}</span></a>"##,
            operation_status_label(key),
            count_of(key),
        );
    }
    body.push_str("</nav>");

    let mut rows_html = String::new();
    for row in &rows {
        let op_id = row.operation_id;
        let (date, time) = time_meta(&row.created_at);
        let mut receipt = match (&row.receipt, row.expires_at.as_deref()) {
            (Some(receipt), _) => format!(
                r##"<div class="strong">applied · {}</div><div class="tiny">回执已幂等确认</div>"##,
                hhmm(receipt)
            ),
            (None, Some(expires)) if row.status == "approved" => format!(
                r##"<div class="strong">有效期至 {} UTC</div><div class="tiny">等待应用核销</div>"##,
                hhmm(expires)
            ),
            _ => r##"<span class="faint">—</span>"##.to_owned(),
        };
        if !row.execution_error.is_empty() {
            let _ = write!(
                receipt,
                r##"<div class="tiny" style-placeholder>{}</div>"##,
                escape(&row.execution_error)
            );
        }
        let decision = if row.status == "pending" && session.role == Role::Security {
            format!(
                r##"<div class="op-action-stack"><form method="post" action="/console/operations/{op_id}/approve" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="decision_reason" value=""><button class="btn btn-primary xs" type="submit">批准</button></form><form method="post" action="/console/operations/{op_id}/reject" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="decision_reason" value=""><button class="btn outline-danger xs" type="submit">拒绝</button></form><span class="hint">批准后 15 分钟内有效</span></div>"##,
                csrf = escape(&csrf)
            )
        } else if !row.decision_reason.is_empty() {
            format!(
                r##"<div class="tiny">{}</div>"##,
                escape(&row.decision_reason)
            )
        } else {
            r##"<span class="faint">—</span>"##.to_owned()
        };
        let _ = write!(
            rows_html,
            r##"<tr><td><div class="strong">{op_short}</div><div class="tiny">{date}</div><div class="tiny">{time} UTC</div></td>
              <td><div class="strong">{app}</div><div class="sub"><code>{action}</code></div></td>
              <td><div class="strong">{target}</div><div class="sub">{summary}</div></td>
              <td><span class="strong">{requester}</span>{reason}</td>
              <td>{status}</td>
              <td>{receipt}</td>
              <td>{decision}</td></tr>"##,
            op_short = &op_id.to_string()[..8],
            date = escape(&date),
            time = escape(&time),
            app = escape(&row.application_id),
            action = escape(&row.action),
            target = escape(&row.target),
            summary = escape(&row.summary),
            requester = escape(&row.requester),
            reason = if row.reason.is_empty() {
                String::new()
            } else {
                format!(r##"<div class="tiny">{}</div>"##, escape(&row.reason))
            },
            status = operation_status_badge(&row.status),
        );
    }
    if rows.is_empty() {
        rows_html.push_str(&format!(
            r##"<tr><td colspan="7"><div class="table-empty">当前筛选范围（{}）下没有受管操作。</div></td></tr>"##,
            operation_status_label(active_status)
        ));
    }

    let _ = write!(
        body,
        r##"<section class="card list-card" aria-labelledby="operations-title"><header class="card-head"><h2 id="operations-title">受管操作</h2><span class="meta">{} 条 &nbsp;·&nbsp; 显示 {}</span></header><div class="table-wrap"><table class="tbl"><thead><tr><th scope="col">操作</th><th scope="col">应用 · 动作</th><th scope="col">对象 / 摘要</th><th scope="col">发起人</th><th scope="col">状态</th><th scope="col">回执 / 有效期</th><th scope="col">裁决</th></tr></thead><tbody>{rows_html}</tbody></table></div>{pager}<div class="table-foot-note">发起人或应用停用后，在途操作立即关闭新鉴权并进入撤销确认；待回执后自动完成停用。</div></section>
        <div class="process-bar"><div class="process-label"><strong>协议时序</strong><span>SUBMIT → REVIEW → CLAIM → RECEIPT</span></div><div class="process-steps"><span>01 提交</span><span class="arrow" aria-hidden="true">→</span><span>02 安全复核</span><span class="arrow" aria-hidden="true">→</span><span>03 批准 · 15 分钟</span><span class="arrow" aria-hidden="true">→</span><span>04 应用核销</span><span class="arrow" aria-hidden="true">→</span><span>05 回执</span><span class="arrow" aria-hidden="true">→</span><span>06 完成 / 关闭</span></div></div>"##,
        rows.len(),
        rows.len(),
        rows_html = rows_html,
        pager = pager_html(pager),
    );
    body = body.replace(" style-placeholder", "");
    shell(
        session,
        true,
        "/console/operations",
        "11 / MANAGED OPERATIONS",
        "受管操作",
        "应用提交的受管变更、生效窗口与执行回执；批准后 15 分钟内可核销。",
        r##"<a class="btn secondary" href="/console/operations">刷新</a>"##,
        &body,
    )
}

/* ============================== Audit ledger ============================== */

fn audit_query_string(filter: &AuditFilter, format: &str) -> String {
    let mut params = Vec::new();
    if let Some(ref value) = filter.event {
        params.push(format!("event={}", encode_query(value)));
    }
    if let Some(ref value) = filter.application_id {
        params.push(format!("application_id={}", encode_query(value)));
    }
    if let Some(ref value) = filter.operation_id {
        params.push(format!("operation_id={}", encode_query(value)));
    }
    if let Some(ref value) = filter.actor {
        params.push(format!("actor={}", encode_query(value)));
    }
    if let Some(ref value) = filter.from {
        params.push(format!("from={}", encode_query(value)));
    }
    if let Some(ref value) = filter.to {
        params.push(format!("to={}", encode_query(value)));
    }
    params.push(format!("format={format}"));
    params.join("&")
}

fn audit_clear_href(filter: &AuditFilter, skip: &str) -> String {
    let mut params = Vec::new();
    let mut add = |key: &str, value: Option<&String>| {
        if key != skip
            && let Some(value) = value
            && !value.is_empty()
        {
            params.push(format!("{key}={}", encode_query(value)));
        }
    };
    add("event", filter.event.as_ref());
    add("application_id", filter.application_id.as_ref());
    add("operation_id", filter.operation_id.as_ref());
    add("actor", filter.actor.as_ref());
    add("from", filter.from.as_ref());
    add("to", filter.to.as_ref());
    if params.is_empty() {
        "/console/audit".to_owned()
    } else {
        format!("/console/audit?{}", params.join("&"))
    }
}

fn audit_category(event_type: &str) -> (&'static str, String) {
    let prefix = event_type.split('.').next().unwrap_or("event");
    let class = match prefix {
        "console" => "session",
        "decision" => "decision",
        "authorization" | "grant" | "application" | "role" | "policy" | "menu" | "operation"
        | "recovery" | "identity_source" => "system",
        _ => "",
    };
    let label = match prefix {
        "console" => "SESSION",
        "decision" => "DECISION",
        "authorization" | "grant" | "application" | "role" | "policy" | "menu" | "operation"
        | "recovery" | "identity_source" => "SYSTEM",
        "governance" => "GOVERNANCE",
        other => return (class, other.to_owned()),
    };
    (class, label.to_owned())
}

pub(super) fn audit(
    session: &Session,
    filter: &AuditFilter,
    applications: &[String],
    rows: Vec<AuditEventRow>,
    pager: &Pager,
) -> String {
    let csv_href = format!(
        "/console/audit/export?{}",
        audit_query_string(filter, "csv")
    );
    let jsonl_href = format!(
        "/console/audit/export?{}",
        audit_query_string(filter, "jsonl")
    );
    let mut body = String::new();

    let _ = write!(
        body,
        r##"<form class="card filter-card" method="get" action="/console/audit"><div class="filter-head"><span class="overline">筛选条件</span><span class="meta">时间均为 UTC &nbsp;·&nbsp; 导出上限 5000 条</span></div>
          <div class="filter-grid">
            <div class="field"><label for="audit-event">事件类型</label><input id="audit-event" name="event" maxlength="128" value="{}" placeholder="例如 governance.request_submitted"></div>
            <div class="field"><label for="audit-app">应用标识</label><select id="audit-app" name="application_id"><option value="">全部应用</option>{app_options}</select></div>
            <div class="field"><label for="audit-op">操作 ID / 目标</label><input id="audit-op" name="operation_id" maxlength="128" value="{}" placeholder="输入操作 UUID 或目标标识"></div>
            <div class="field"><label for="audit-actor">操作人</label><input id="audit-actor" name="actor" maxlength="128" value="{}" placeholder="用户名或 person:UUID"></div>
            <div class="field"><label for="audit-from">开始日期（UTC）</label><input id="audit-from" name="from" type="date" value="{}"></div>
            <div class="field"><label for="audit-to">结束日期（UTC）</label><input id="audit-to" name="to" type="date" value="{}"></div>
          </div>
          <div class="filter-actions"><button class="btn btn-primary sm" type="submit">筛选</button><a class="btn secondary sm" href="/console/audit">清除筛选</a><span class="spacer"></span><span class="meta">按发生时间倒序 &nbsp;·&nbsp; 只追加不可变</span></div>
          {chips}
        </form>"##,
        escape(filter.event.as_deref().unwrap_or("")),
        escape(filter.operation_id.as_deref().unwrap_or("")),
        escape(filter.actor.as_deref().unwrap_or("")),
        escape(filter.from.as_deref().unwrap_or("")),
        escape(filter.to.as_deref().unwrap_or("")),
        app_options = {
            let mut out = String::new();
            let mut has_selected = filter.application_id.is_none();
            for app in applications {
                let selected = if filter.application_id.as_deref() == Some(app.as_str()) {
                    has_selected = true;
                    " selected"
                } else {
                    ""
                };
                let _ = write!(
                    out,
                    r##"<option value="{}"{selected}>{}</option>"##,
                    escape(app),
                    escape(app)
                );
            }
            if !has_selected && let Some(app) = filter.application_id.as_deref() {
                let _ = write!(
                    out,
                    r##"<option value="{}" selected>{}</option>"##,
                    escape(app),
                    escape(app)
                );
            }
            out
        },
        chips = {
            let mut chips = String::new();
            let fields: [(&str, &str, Option<&String>); 6] = [
                ("event", "事件类型", filter.event.as_ref()),
                ("application_id", "应用", filter.application_id.as_ref()),
                ("operation_id", "操作 ID", filter.operation_id.as_ref()),
                ("actor", "操作人", filter.actor.as_ref()),
                ("from", "开始日期", filter.from.as_ref()),
                ("to", "结束日期", filter.to.as_ref()),
            ];
            let mut any = false;
            for (key, label, value) in fields {
                if let Some(value) = value
                    && !value.is_empty()
                {
                    any = true;
                    let _ = write!(
                        chips,
                        r##"<a class="filter-chip" href="{}">{}：{} <span class="x" aria-hidden="true">×</span></a>"##,
                        escape(&audit_clear_href(filter, key)),
                        label,
                        escape(value)
                    );
                }
            }
            if any {
                format!(r##"<div class="filter-chips">{chips}</div>"##)
            } else {
                String::new()
            }
        },
    );

    let mut event_rows = String::new();
    for row in &rows {
        let (date, time) = time_meta(&row.occurred_at);
        let (cat_class, cat_label) = audit_category(&row.event_type);
        let pretty =
            serde_json::to_string_pretty(&row.details).unwrap_or_else(|_| row.details.to_string());
        let _ = write!(
            event_rows,
            r##"<tr><td><div class="strong">{time}</div><div class="tiny">{date}</div></td><th scope="row"><span class="event-dot {cat_class}" aria-hidden="true"></span><code class="event-type">{event_type}</code><span class="event-cat" aria-hidden="true">{cat_label}</span></th><td><span class="strong">{actor}</span></td><td><code class="code-inline">{target}</code></td><td>v{version}</td><td><details class="event-details"><summary>查看</summary><pre><code>{pretty}</code></pre></details></td></tr>"##,
            time = escape(&time),
            date = escape(&date),
            cat_class = cat_class,
            event_type = escape(&row.event_type),
            cat_label = cat_label,
            actor = escape(&row.actor),
            target = escape(&row.target),
            version = row.authorization_version,
            pretty = escape(&pretty),
        );
    }
    if event_rows.is_empty() {
        event_rows.push_str(r##"<tr><td colspan="6"><div class="table-empty">当前筛选范围没有事件。</div></td></tr>"##);
    }

    let detail_html = if let Some(row) = rows.first() {
        let (date, time) = time_meta(&row.occurred_at);
        let pretty =
            serde_json::to_string_pretty(&row.details).unwrap_or_else(|_| row.details.to_string());
        let op_link = row
            .details
            .get("operation_id")
            .and_then(|value| value.as_str())
            .filter(|value| !value.is_empty())
            .map(|value| {
                format!(
                    r##"<a class="text-link" href="/console/approvals?id={}"><span>在审批收件箱中打开</span><span aria-hidden="true">→</span></a>"##,
                    encode_query(value)
                )
            })
            .unwrap_or_default();
        format!(
            r##"<section class="card detail-card" aria-labelledby="event-detail-title"><header class="card-head" style-placeholder><h2 id="event-detail-title">事件详情</h2><span class="immutable-badge">不可变</span></header>
              <dl style-placeholder>
                <div class="detail-field"><div><dt>事件类型</dt><dd>{event_type}</dd></div><button class="copy-link" type="button" data-copy-value="{event_type}">复制</button></div>
                <div class="detail-field"><div><dt>发生时间</dt><dd>{date} {time} UTC</dd></div><button class="copy-link" type="button" data-copy-value="{date} {time} UTC">复制</button></div>
                <div class="detail-field"><div><dt>操作人</dt><dd>{actor}</dd></div></div>
                <div class="detail-field"><div><dt>目标</dt><dd>{target}</dd></div><button class="copy-link" type="button" data-copy-value="{target}">复制</button></div>
                <div class="detail-field"><div><dt>授权版本</dt><dd>v{version}</dd></div></div>
                <div class="detail-field"><div><dt>事件 ID</dt><dd>{id}</dd></div><button class="copy-link" type="button" data-copy-value="{id}">复制</button></div>
              </dl>
              <div class="detail-group"><p class="field-label">详情 / PAYLOAD</p><pre class="payload">{pretty}</pre>{op_link}</div>
            </section>"##,
            event_type = escape(&row.event_type),
            date = escape(&date),
            time = escape(&time),
            actor = escape(&row.actor),
            target = escape(&row.target),
            version = row.authorization_version,
            id = row.id,
            pretty = escape(&pretty),
            op_link = op_link,
        )
    } else {
        r##"<section class="card side-card" aria-labelledby="event-detail-title"><header class="card-head"><h2 id="event-detail-title">事件详情</h2><span class="immutable-badge">不可变</span></header><div class="table-empty">当前筛选范围没有可展示的事件。</div></section>"##.to_owned()
    };

    let _ = write!(
        body,
        r##"<div class="audit-layout"><section class="card list-card" aria-labelledby="events-title"><header class="card-head"><h2 id="events-title">事件记录</h2><span class="meta">显示 {} 条 &nbsp;·&nbsp; 按发生时间倒序</span></header><div class="table-wrap"><table class="tbl audit-table"><thead><tr><th scope="col">时间（UTC）</th><th scope="col">事件类型</th><th scope="col">操作人</th><th scope="col">目标</th><th scope="col">版本</th><th scope="col">详情</th></tr></thead><tbody>{event_rows}</tbody></table></div>{pager}<div class="table-foot-note">审计事件只追加不修改；导出附 x-triad-export-digest 摘要头，可用 audit-digest 核对。</div></section>{detail_html}</div>"##,
        rows.len(),
        event_rows = event_rows,
        pager = pager_html(pager),
        detail_html = detail_html.replace(" style-placeholder", ""),
    );

    shell(
        session,
        true,
        "/console/audit",
        "12 / AUDIT LEDGER",
        "审计记录",
        "所有判定、批准与治理动作的不可变留痕；可按操作 ID 与目标回溯完整证据链。",
        &format!(
            r##"<a class="btn secondary" href="{}">导出 CSV</a><a class="btn secondary" href="{}">导出 JSONL</a>"##,
            escape(&csv_href),
            escape(&jsonl_href)
        ),
        &body,
    )
}

/* ============================== Audit policy ============================== */

fn audit_granularity_badge(granularity: &str) -> String {
    match granularity {
        "denials" => badge("", "仅拒绝"),
        "summary" => badge("danger", "汇总"),
        _ => badge("ok", "逐笔"),
    }
}

pub(super) fn audit_policy(
    session: &Session,
    policies: Vec<AuditPolicyRow>,
    applications: Vec<String>,
    retention_days: i32,
    notice: Option<&str>,
    pager: &Pager,
) -> String {
    let csrf = session.csrf();
    let mut body = render_notice(notice, false);
    let mut rows = String::new();
    for policy in &policies {
        let action = if session.role == Role::System {
            format!(
                r##"<form method="post" action="/console/audit-policy/delete" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="application_id" value="{app}"><input type="hidden" name="action" value="{action}"><button class="btn outline-danger xs" type="submit">恢复逐笔</button></form>"##,
                csrf = escape(&csrf),
                app = escape(&policy.application_id),
                action = escape(&policy.action),
            )
        } else {
            r##"<span class="faint">—</span>"##.to_owned()
        };
        let _ = write!(
            rows,
            r##"<tr><td><div class="strong">{app}</div></td><td><code>{action}</code></td><td>{gran}</td><td><span class="strong">{by}</span></td><td class="timestamp">{at}</td><td>{controls}</td></tr>"##,
            app = escape(&policy.application_id),
            action = escape(&policy.action),
            gran = audit_granularity_badge(&policy.granularity),
            by = escape(&policy.updated_by),
            at = escape(&policy.updated_at),
            controls = action,
        );
    }
    if rows.is_empty() {
        rows.push_str(r##"<tr><td colspan="6"><div class="table-empty">当前没有专门配置的审计粒度，所有判定按逐笔留痕。</div></td></tr>"##);
    }

    let mut app_options = String::from(r##"<option value="">请选择应用</option>"##);
    for application in &applications {
        let _ = write!(
            app_options,
            r##"<option value="{id}">{id}</option>"##,
            id = escape(application)
        );
    }

    let main_cards = format!(
        r##"<section class="card list-card" aria-labelledby="granularity-title"><header class="card-head"><h2 id="granularity-title">业务访问审计粒度</h2><span class="meta">{policy_count} 条配置 &nbsp;·&nbsp; 未配置默认逐笔</span></header><div class="table-wrap"><table class="tbl"><thead><tr><th scope="col">应用 / 动作</th><th scope="col">粒度</th><th scope="col">配置人</th><th scope="col">时间（UTC）</th><th scope="col">操作</th></tr></thead><tbody>{rows}</tbody></table></div>{pager}<div class="table-foot-note">显示 {policy_count} 条 · 要求逐笔持久化的粒度在事件落库前不返回成功判定。</div></section>
          <section class="card" aria-labelledby="three-title"><header class="card-head"><h2 id="three-title">三种粒度</h2><span class="meta">留痕密度决定存储成本与查证能力</span></header><div class="gran-cards">
            <div class="gran-card full"><div class="gran-title"><strong>逐笔</strong><span>FULL</span></div><p>记录每个允许与拒绝的判定。</p><div class="gran-foot">高密度 · 完整证据链</div></div>
            <div class="gran-card denials"><div class="gran-title"><strong>仅拒绝</strong><span>DENIALS</span></div><p>只记录被拒绝的判定。</p><div class="gran-foot">中密度 · 保留拒绝证据</div></div>
            <div class="gran-card summary"><div class="gran-title"><strong>汇总</strong><span>SUMMARY</span></div><p>不写逐笔，按小时累计计数。</p><div class="gran-foot">低密度 · 仅计数</div></div>
          </div></section>"##,
        policy_count = policies.len(),
        rows = rows,
        pager = pager_html(pager),
    );
    let retention_readonly = format!(
        r##"<section class="card side-card" aria-labelledby="retention-title"><header class="card-head"><h2 id="retention-title">审计留存期</h2><span class="meta">全平台</span></header><div class="retention-big"><strong>{retention_days}</strong><span>天</span></div><p class="retention-sub">当前留存期（由系统管理员维护）</p><p class="side-note">留存期为 0 表示不清理；到期事件由管理命令 prune-audit 清理。</p></section>"##,
        retention_days = retention_days,
    );
    if session.role == Role::System {
        let retention_card = format!(
            r##"<section class="card side-card" aria-labelledby="retention-title"><header class="card-head"><h2 id="retention-title">审计留存期</h2><span class="meta">全平台</span></header><div class="retention-big"><strong>{retention_days}</strong><span>天</span></div><p class="retention-sub">当前留存期</p><div class="retention-action"><a class="btn secondary full" href="#retention-form">修改留存期</a></div><p class="side-note">留存期为 0 表示不清理；到期事件由管理命令 prune-audit 清理。</p></section>"##,
            retention_days = retention_days,
        );
        let config_dialog = format!(
            r##"<dialog class="card form-card modal" id="policy-form" aria-labelledby="config-title"><header class="card-head"><h2 id="config-title">配置审计粒度</h2><span class="meta">系统管理员</span></header><div class="card-body">
              <form class="form-stack" method="post" action="/console/audit-policy"><input type="hidden" name="csrf" value="{csrf}">
                <div class="field"><label for="audit-policy-app">应用</label><select id="audit-policy-app" name="application_id" required>{app_options}</select></div>
                <div class="field"><label for="audit-policy-action">动作</label><input id="audit-policy-action" name="action" maxlength="100" placeholder="应用能力清单登记的动作" required></div>
                <div class="field"><span class="lbl">粒度</span>
                  <div class="choice-boxes">
                    <label class="choice-box"><input type="radio" name="granularity" value="full" checked><span class="choice-body"><span class="choice-radio"></span><span><span class="choice-title">逐笔 &nbsp;FULL</span><span class="choice-desc">记录每个允许与拒绝的判定</span></span></span></label>
                    <label class="choice-box"><input type="radio" name="granularity" value="denials"><span class="choice-body"><span class="choice-radio"></span><span><span class="choice-title">仅拒绝 &nbsp;DENIALS</span><span class="choice-desc">只记录被拒绝的判定</span></span></span></label>
                    <label class="choice-box"><input type="radio" name="granularity" value="summary"><span class="choice-body"><span class="choice-radio"></span><span><span class="choice-title">汇总 &nbsp;SUMMARY</span><span class="choice-desc">不写逐笔，按小时累计计数</span></span></span></label>
                  </div>
                </div>
                <button class="btn btn-primary full" type="submit">保存粒度配置</button>
                <p class="hint">保存后立即影响该应用 / 动作的后续判定；要求逐笔持久化的粒度在事件落库前不返回成功判定。</p>
              </form></div></dialog>"##,
            csrf = escape(&csrf),
            app_options = app_options,
        );
        let retention_dialog = format!(
            r##"<dialog class="card form-card modal" id="retention-form" aria-labelledby="retention-edit-title"><header class="card-head"><h2 id="retention-edit-title">修改审计留存期</h2><span class="meta">全平台</span></header><div class="card-body">
              <form class="form-stack" method="post" action="/console/audit-policy/retention"><input type="hidden" name="csrf" value="{csrf}">
                <div class="field"><label for="retention-days">留存天数</label><input id="retention-days" name="days" type="number" min="0" max="36500" value="{retention_days}" required></div>
                <p class="hint">0 表示不清理；到期事件由 prune-audit 命令清理。</p>
                <button class="btn btn-primary full" type="submit">更新留存期</button>
              </form></div></dialog>"##,
            csrf = escape(&csrf),
            retention_days = retention_days,
        );
        let _ = write!(
            body,
            r##"<div class="two-col"><div class="stack">{main_cards}</div><div class="stack">{retention_card}</div></div>{config_dialog}{retention_dialog}"##,
            main_cards = main_cards,
            retention_card = retention_card,
            config_dialog = config_dialog,
            retention_dialog = retention_dialog,
        );
    } else {
        let _ = write!(
            body,
            r##"<div class="two-col"><div class="stack">{main_cards}</div><div class="stack">{retention_readonly}</div></div>"##,
            main_cards = main_cards,
            retention_readonly = retention_readonly,
        );
    }

    shell(
        session,
        true,
        "/console/audit-policy",
        "13 / AUDIT GRANULARITY",
        "审计粒度",
        "按应用与动作配置留痕密度，并设定全平台审计留存期。",
        if session.role == Role::System {
            r##"<a class="btn btn-primary" href="#policy-form">配置粒度</a>"##
        } else {
            ""
        },
        &body,
    )
}

/* ============================== Multi-factor authentication ============================== */

fn grouped_secret(secret: &str) -> String {
    let mut out = String::new();
    for (index, ch) in secret.chars().enumerate() {
        if index > 0 && index % 4 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

fn fake_qr_matrix(seed: &str) -> String {
    let mut bytes = seed.bytes().collect::<Vec<_>>();
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for byte in bytes.drain(..) {
        state ^= byte as u64;
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
    }
    let mut cells = String::new();
    let size = 25usize;
    let in_finder = |x: usize, y: usize| -> Option<bool> {
        let zones = [(0usize, 0usize), (size - 7, 0), (0, size - 7)];
        for (zx, zy) in zones {
            if x >= zx && x < zx + 7 && y >= zy && y < zy + 7 {
                let dx = x - zx;
                let dy = y - zy;
                let edge = dx == 0 || dx == 6 || dy == 0 || dy == 6;
                let center = (2..=4).contains(&dx) && (2..=4).contains(&dy);
                return Some(edge || center);
            }
        }
        // quiet separator around finders
        for (zx, zy) in zones {
            if x >= zx.saturating_sub(1)
                && x < (zx + 8).min(size)
                && y >= zy.saturating_sub(1)
                && y < (zy + 8).min(size)
            {
                return Some(false);
            }
        }
        None
    };
    for y in 0..size {
        for x in 0..size {
            let on = match in_finder(x, y) {
                Some(value) => value,
                None => {
                    let mut v = state
                        .wrapping_add((x as u64 + 1).wrapping_mul(0x9e3779b97f4a7c15))
                        .wrapping_add((y as u64 + 1).wrapping_mul(0xbf58476d1ce4e5b9));
                    v ^= v >> 30;
                    v = v.wrapping_mul(0xbf58476d1ce4e5b9);
                    v ^= v >> 27;
                    (v & 1) == 1
                }
            };
            if on {
                let _ = write!(
                    cells,
                    r##"<rect x="{}" y="{}" width="1" height="1"/>"##,
                    x + 1,
                    y + 1
                );
            }
        }
    }
    format!(
        r##"<svg viewBox="0 0 27 27" role="img" aria-label="验证器登记二维码示意图"><rect width="27" height="27" fill="#fff"/><g fill="#111">{cells}</g></svg>"##
    )
}

pub(super) fn mfa(session: &Session, enabled: bool, pending_secret: Option<String>) -> String {
    let csrf = session.csrf();
    let mut left = String::new();
    if enabled {
        let sample = r##"<span class="otp-cell" aria-hidden="true">•</span><span class="otp-cell" aria-hidden="true">•</span><span class="otp-cell" aria-hidden="true">•</span><span class="otp-cell" aria-hidden="true">•</span><span class="otp-cell" aria-hidden="true">•</span><span class="otp-cell" aria-hidden="true">•</span>"##;
        let _ = write!(
            left,
            r##"<section class="card mfa-card" aria-labelledby="mfa-title"><div class="mfa-head-row"><div><div class="overline" style-placeholder>AUTHENTICATOR ACTIVE</div><h1 id="mfa-title">验证器已绑定</h1></div>{enabled_badge}</div>
              <p class="lead">登录时需要输入验证器应用生成的 6 位验证码。</p>
              <div class="rule"></div>
              <p class="field-label">当前验证码示例</p>
              <div class="mfa-sample-row"><div class="otp" aria-hidden="true">{sample}</div><div class="mfa-timer"><strong>每 30 秒更新一次</strong><div class="track"><span></span></div><small>验证器每 30 秒生成新验证码</small></div></div>
              <div class="rule"></div>
              <dl class="ledger">
                <div><dt>验证器</dt><dd>TOTP · SHA-1 · 6 位 · 30 秒</dd></div>
                <div><dt>账号</dt><dd>{username} / {role}</dd></div>
              </dl>
              <div class="rule"></div>
              <h3>停用多因素认证</h3>
              <p class="hint">停用会降低账号安全，下一次登录仅需口令。</p>
              <form class="otp-input-row" method="post" action="/console/mfa/disable"><input type="hidden" name="csrf" value="{csrf}">
                <div class="field"><label for="mfa-disable-code">当前验证码</label><input id="mfa-disable-code" name="code" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="6 位数字" required></div>
                <button class="btn outline-danger" type="submit">停用多因素认证</button>
              </form></section>"##,
            enabled_badge = badge("ok", "已启用"),
            sample = sample,
            username = escape(&session.username),
            role = session.role.label(),
            csrf = escape(&csrf),
        );
    } else if let Some(secret) = pending_secret.as_deref() {
        let grouped = grouped_secret(secret);
        let _ = write!(
            left,
            r##"<section class="card mfa-card" aria-labelledby="mfa-title"><div class="mfa-head-row"><div><div class="overline">ENROLL AUTHENTICATOR</div><h1 id="mfa-title">登记验证器</h1></div><span class="meta">步骤 1 / 2</span></div>
              <p class="lead">使用任意 TOTP 验证器应用（如 1Password、Authy、Microsoft Authenticator）。</p>
              <div class="enroll-grid">
                <div class="qr-box">{qr}</div>
                <div class="enroll-steps">
                  <div class="enroll-step"><h3>01 &nbsp;扫描二维码</h3><p>用验证器应用扫描左侧二维码。无法扫描时，手动输入下方密钥。</p></div>
                  <div class="enroll-step"><p class="field-label">密钥 / SETUP KEY</p><div class="secret-panel"><div class="secret-value"><span class="secret-label">仅显示一次 · 请勿截图分享</span><code id="mfa-secret">{grouped}</code></div><button class="btn-on-dark" type="button" data-copy="#mfa-secret">复制</button></div></div>
                  <p class="enroll-foot">TOTP · SHA-1 · 30 秒 · 6 位</p>
                </div>
              </div>
              <div class="rule"></div>
              <div class="enroll-step"><h3>02 &nbsp;输入 6 位验证码</h3><p>输入验证器当前显示的 6 位数字，完成绑定。</p></div>
              <form method="post" action="/console/mfa/confirm"><input type="hidden" name="csrf" value="{csrf}">
                <div class="otp-input-row">{otp}<button class="btn btn-primary" type="submit">确认并启用</button></div>
                <p class="otp-hint-line">验证码每 30 秒更新；连续错误 5 次将暂时锁定。</p>
              </form>
              <div class="mfa-banner"><strong>启用后</strong>登录需要验证码；敏感写入需要 15 分钟内的近期验证。</div></section>"##,
            qr = fake_qr_matrix(secret),
            grouped = escape(&grouped),
            csrf = escape(&csrf),
            otp = otp_widget("code", "验证码", false),
        );
    } else {
        let _ = write!(
            left,
            r##"<section class="card mfa-card" aria-labelledby="mfa-title"><div class="mfa-head-row"><div><div class="overline">ENROLL AUTHENTICATOR</div><h1 id="mfa-title">登记验证器</h1></div><span class="meta">尚未开始</span></div>
              <p class="lead">使用任意 TOTP 验证器应用（如 1Password、Authy、Microsoft Authenticator）。</p>
              <div class="rule"></div>
              <p class="hint">点击开始登记后生成一次性密钥与二维码。密钥只显示一次，服务端加密保存；启用后登录与敏感写入都需要近期验证码。</p>
              <form class="actions" method="post" action="/console/mfa/begin"><input type="hidden" name="csrf" value="{csrf}"><button class="btn btn-primary" type="submit">开始登记</button></form></section>"##,
            csrf = escape(&csrf),
        );
    }

    let status_card = if enabled {
        let recent_badge = if session.mfa_verified_recent {
            badge("ok", "敏感写入有效")
        } else {
            badge("", "需重新验证")
        };
        let recent_state = if session.mfa_verified_recent {
            "敏感写入窗口有效"
        } else {
            "需重新验证"
        };
        let recent_rows = format!(
            r##"<div class="side-row"><span>当前状态</span><strong>{recent_state}</strong></div><div class="side-row"><span>登录保护</span><strong>已启用</strong></div><div class="side-row"><span>敏感写入</span><strong>15 分钟窗口</strong></div><div class="side-row"><span>离线恢复</span><strong>已配置</strong></div>"##,
        );
        format!(
            r##"<section class="card side-card" aria-labelledby="recent-title"><header class="card-head"><h2 id="recent-title">近期验证</h2>{recent_badge}</header><div class="side-ledger">{recent_rows}</div><p class="side-note">验证器丢失时请联系部署负责人执行离线恢复。</p></section>"##,
        )
    } else {
        r##"<section class="card side-card" aria-labelledby="mfa-state-title"><header class="card-head"><h2 id="mfa-state-title">当前状态</h2><span class="badge muted">未启用</span></header><div class="card-body" style-placeholder><h3>尚未绑定验证器</h3><p class="hint">启用后，该账号的登录与敏感写入将受保护。</p></div><div class="side-ledger"><div class="side-row"><span>登录</span><strong>口令 + 6 位验证码</strong></div><div class="side-row"><span>敏感写入</span><strong>15 分钟内完成过验证</strong></div><div class="side-row"><span>失败保护</span><strong>连续 5 次错误锁定 5 分钟</strong></div><div class="side-row"><span>恢复方式</span><strong>两名恢复联系人离线确认</strong></div></div><p class="side-note">验证器丢失时使用离线恢复，不要关闭保护。</p></section>"##.to_owned()
    };
    let dark_card = if enabled {
        r##"<div class="dark-side-card"><div class="overline">使用建议</div><h3>只在可信设备上验证</h3><p>验证码 30 秒更新，过期后等待下一次。不要向任何人透露验证码或密钥。</p><small>TOTP / RFC 6238</small></div>"##
    } else {
        r##"<div class="dark-side-card"><div class="overline">安全提示</div><h3>不要把验证码或密钥告诉他人。</h3><p>平台工作人员不会索要验证码。若收到可疑请求，请通过审计记录查证。</p><small>TOTP / RFC 6238</small></div>"##
    };

    let mut body = render_notice(None, false);
    let _ = write!(
        body,
        r##"<div class="mfa-detail">{left}<div class="stack">{status_card}{dark_card}</div></div>"##,
    );
    body = body.replace(" style-placeholder", "");
    shell(
        session,
        false,
        "/console/mfa",
        "15 / SECURITY",
        "多因素认证",
        "使用验证器应用生成的一次性验证码，保护登录与敏感写入。",
        "",
        &body,
    )
}

pub(super) fn mfa_required(csrf: &str, return_to: &str) -> String {
    let body = format!(
        r##"<div class="mfa-required">
          <aside class="mfa-side">{brand}<div class="overline light" style-placeholder>SECURITY CHECK &nbsp;/&nbsp; 02</div><p class="hero-title">验证你的<br>操作身份。</p><p class="hero-lines">敏感写入要求 15 分钟内完成过<br>多因素验证。验证只用于本次操作。</p><div class="context-box"><div class="overline">正在进行</div><strong>需要进行近期多因素验证</strong><small>操作路径 &nbsp;{return_to}</small></div></aside>
          <main id="main" class="mfa-main"><div class="mfa-box"><div class="overline">STEP-UP VERIFICATION</div><h1>输入 6 位验证码</h1><p class="lead">打开已绑定的验证器应用，输入当前显示的 6 位数字。</p>
            <form class="auth-form" method="post" action="/console/mfa/verify"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="return_to" value="{return_to}">{otp}<p class="otp-hint">验证码每 30 秒更新；连续错误 5 次将锁定 5 分钟并写入审计。</p><div class="quiet-notice">验证码不正确或已过期时，请等待下一次刷新后重新输入。</div><button class="btn btn-primary xl full" type="submit"><span>验证并继续</span><span aria-hidden="true">→</span></button></form>
            <div class="auth-links"><a class="text-link muted" href="/console/workbench"><span aria-hidden="true">←</span> 返回工作台</a><a class="text-link" href="/recovery"><span>验证器丢失？查看离线恢复</span><span aria-hidden="true">→</span></a></div>
            <div class="auth-rule"></div><div class="auth-notes"><span>验证通过后会话获得 15 分钟敏感写入窗口。</span><span>连续错误 5 次将锁定 5 分钟并写入审计。</span></div>
          </div><div class="auth-foot meta">TRIAD GOVERNANCE&nbsp;&nbsp;/&nbsp;&nbsp;MFA VERIFY</div></main>
        </div>"##,
        brand = brand("/console/login", true),
        csrf = escape(csrf),
        return_to = escape(return_to),
        otp = otp_widget("code", "6 位验证码", false),
    );
    let body = body.replace(" style-placeholder", "");
    document("需要近期多因素验证", &body)
}

/* ============================== Offline recovery ============================== */

pub(super) fn recovery() -> String {
    let body = format!(
        r##"{bar}
        <main id="main" class="recovery-page">
          <header class="recovery-head"><div class="overline">CONTINUITY / OFFLINE RECOVERY</div><h1>离线恢复</h1><p>当控制台无法登录或三员岗位缺失时，由两名恢复联系人分别使用各自的一次性凭据完成恢复。</p></header>
          <div class="recovery-grid">
            <aside class="recovery-rules"><h2>恢复规则</h2>
              <div class="recovery-rule"><span class="n">01</span><strong>两人分别确认</strong><p>发起与确认必须由不同联系人完成，同一人不能确认自己的请求。</p></div>
              <div class="recovery-rule"><span class="n">02</span><strong>请求一小时有效</strong><p>创建后把请求标识交给另一位联系人，由其在有效期内确认。</p></div>
              <div class="recovery-rule"><span class="n">03</span><strong>凭据用后作废</strong><p>执行成功后，两份恢复凭据立即失效，下一次恢复前需重新签发。</p></div>
              <div class="callout amber"><strong>请确认你处于可信环境</strong><p>恢复会重置登录口令或补任岗位。仅从受信设备操作，并在完成后立即将凭据离线封存。</p></div>
              <p class="recovery-footnote">需要帮助？联系部署负责人或查阅离线恢复手册。</p>
            </aside>
            <section class="card recovery-card" aria-labelledby="recovery-request-title"><div class="rc-head"><span class="n">01</span><h2 id="recovery-request-title">发起恢复请求</h2><small>第一名恢复联系人</small></div>
              <form class="form-stack" method="post" action="/recovery/requests">
                <div class="two">
                  <div class="field"><label for="recovery-contact">恢复联系人标识</label><input id="recovery-contact" name="contact" maxlength="100" autocomplete="off" placeholder="recovery.lin" required></div>
                  <div class="field"><label for="recovery-kind">恢复类型</label><select id="recovery-kind" name="kind"><option value="reset_login">恢复登录能力</option><option value="appoint_role">补任岗位</option></select></div>
                </div>
                <div class="field"><label for="recovery-credential">恢复凭据</label><span class="input-wrap"><input id="recovery-credential" name="credential" maxlength="43" autocomplete="off" placeholder="粘贴 43 位一次性恢复凭据" required><button class="input-action" type="button" data-paste-placeholder>粘贴</button></span></div>
                <div class="two">
                  <div class="field"><label for="recovery-target">目标人员标识</label><input id="recovery-target" name="target" maxlength="100" autocomplete="off" placeholder="例如 audit.admin" required></div>
                  <div class="field"><label for="recovery-role">补任岗位（仅补任时）</label><select id="recovery-role" name="role"><option value="">不补任</option><option value="system_admin">系统管理员</option><option value="security_admin">安全管理员</option><option value="audit_admin">审计管理员</option></select></div>
                </div>
                <div class="field"><label for="recovery-reason">恢复原因</label><textarea id="recovery-reason" name="reason" maxlength="500" placeholder="审计管理员口令遗失，需恢复登录能力。" required></textarea></div>
                <button class="btn btn-primary full" type="submit">提交恢复请求</button>
                <p class="hint">提交后将生成请求标识，请交给另一名联系人。</p>
              </form>
            </section>
            <section class="card recovery-card" aria-labelledby="recovery-confirm-title"><div class="rc-head"><span class="n">02</span><h2 id="recovery-confirm-title">另一名恢复联系人确认</h2><small>执行后凭据作废</small></div>
              <form class="form-stack" method="post" action="/recovery/confirm">
                <div class="field"><label for="confirm-request-id">请求标识</label><div class="request-id-box"><div><div class="tag-line">恢复请求标识 · 1 小时内有效</div><input class="req-input" id="confirm-request-id" name="request_id" maxlength="64" autocomplete="off" placeholder="rr_…" required></div><button class="btn secondary xs" type="button" data-copy="#confirm-request-id">复制</button></div></div>
                <div class="field"><label for="confirm-contact">第二位恢复联系人标识</label><input id="confirm-contact" name="contact" maxlength="100" autocomplete="off" placeholder="recovery.zhou" required></div>
                <div class="field"><label for="confirm-credential">恢复凭据</label><span class="input-wrap"><input id="confirm-credential" name="credential" maxlength="43" autocomplete="off" placeholder="粘贴 43 位一次性恢复凭据" required><button class="input-action" type="button" data-paste-placeholder>粘贴</button></span></div>
                <div class="callout sand"><strong>将执行</strong><p>按请求标识执行：恢复登录能力，或补任三员岗位。目标人员与岗位以第一名联系人提交的请求为准。</p></div>
                <div class="alert-danger">确认后两份恢复凭据立即作废，结果不可撤回。</div>
                <button class="btn btn-primary full" type="submit">确认并执行恢复</button>
                <p class="hint">若你不是第二位联系人，请关闭此页面并联系部署负责人。</p>
              </form>
            </section>
          </div>
          <p class="public-footer">12TRIAD GOVERNANCE&nbsp;&nbsp;/&nbsp;&nbsp;OFFLINE RECOVERY</p>
        </main>"##,
        bar = public_bar("离线恢复 / 双人确认", "/console/login"),
    );
    document("离线恢复", &body)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn recovery_rotation(
    session: &Session,
    contacts: Vec<String>,
    pending: Option<RecoveryRotationRow>,
    history: &[RecoveryRotationRow],
    notice: Option<&str>,
) -> String {
    let csrf = session.csrf();
    let mut body = render_notice(notice, false);
    let mut contact_cards = String::new();
    for (index, contact) in contacts.iter().enumerate() {
        let ordinal = match index {
            0 => "第一位联系人",
            1 => "第二位联系人",
            _ => "恢复联系人",
        };
        let _ = write!(
            contact_cards,
            r##"<div class="subcard"><div class="role-person"><span class="avatar dark" aria-hidden="true">{initial}</span><div class="role-person-main"><strong>{name}</strong><small>{ordinal}</small></div>{badge}</div><div class="ledger" style-placeholder><div><dt>凭据摘要</dt><dd>仅保存摘要 · 无法再次查看</dd></div><div><dt>状态</dt><dd>凭据有效</dd></div></div></div>"##,
            initial = escape(&avatar_initial(contact)),
            name = escape(contact),
            ordinal = ordinal,
            badge = badge("ok", "有效"),
        );
    }
    if contacts.is_empty() {
        contact_cards.push_str(r##"<div class="table-empty">未配置恢复联系人。</div>"##);
    }

    let mut history_html = String::new();
    for row in history {
        let status_badge = match row.status.as_str() {
            "applied" => badge("ok", "已签发"),
            "rejected" => badge("danger", "已拒绝"),
            "withdrawn" => badge("muted", "已撤回"),
            _ => badge("", "待复核"),
        };
        let (date, _) = time_meta(&row.created_at);
        let actor = row
            .approver
            .clone()
            .unwrap_or_else(|| row.requester.clone());
        let _ = write!(
            history_html,
            r##"<div class="diff-item"><span class="meta">{date}</span><div><strong>凭据轮换 &nbsp;{op_short}</strong><p>{actor} 复核 · {status_text}{reason}</p></div><span>{status_badge}</span></div>"##,
            date = escape(&date),
            op_short = &row.operation_id.to_string()[..8],
            actor = escape(&actor),
            status_text = match row.status.as_str() {
                "applied" => "新凭据已签发并交付",
                "rejected" => "申请已拒绝",
                "withdrawn" => "申请已撤回",
                _ => "等待复核",
            },
            reason = if row.decision_reason.is_empty() {
                String::new()
            } else {
                format!(" · {}", escape(&row.decision_reason))
            },
        );
    }
    if history_html.is_empty() {
        history_html.push_str(r##"<div class="table-empty">尚无历史轮换记录。</div>"##);
    }

    let pending_html = if let Some(row) = &pending {
        let op_id = row.operation_id;
        let actions = if session.role == Role::Security {
            format!(
                r##"<div class="inline-form"><form method="post" action="/console/recovery-rotation/{op_id}/approve" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input name="decision_reason" maxlength="500" placeholder="复核意见" aria-label="复核意见"><button class="btn btn-primary sm" type="submit">批准并签发</button></form><form method="post" action="/console/recovery-rotation/{op_id}/reject" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><input name="decision_reason" maxlength="500" placeholder="拒绝原因" aria-label="拒绝原因"><button class="btn outline-danger sm" type="submit">拒绝</button></form></div>"##,
                csrf = escape(&csrf)
            )
        } else if row.requester == session.username {
            format!(
                r##"<form method="post" action="/console/recovery-rotation/{op_id}/withdraw" class="inline-form"><input type="hidden" name="csrf" value="{csrf}"><button class="btn outline-danger sm" type="submit">撤回申请</button></form>"##,
                csrf = escape(&csrf)
            )
        } else {
            String::new()
        };
        format!(
            r##"<div class="callout amber"><div class="callout-head"><span class="badge">待复核</span><span class="meta">op {op_short} &nbsp;·&nbsp; {created} UTC &nbsp;·&nbsp; 发起人 {requester}</span></div><h3>申请轮换恢复凭据</h3><p>轮换后将向两名恢复联系人一次性签发新凭据，当前凭据立即失效。批准与签发由集团安全管理员完成；新凭据只在安全管理员页面显示一次。</p><p class="hint">等待复核 · 提交后草稿与旧凭据保持有效</p>{actions}</div>"##,
            op_short = &op_id.to_string()[..8],
            created = escape(&row.created_at),
            requester = escape(&row.requester),
            actions = actions,
        )
    } else {
        String::new()
    };

    let header_action = if session.role == Role::System && pending.is_none() {
        format!(
            r##"<form method="post" action="/console/recovery/credentials"><input type="hidden" name="csrf" value="{csrf}"><button class="btn btn-primary" type="submit">申请轮换恢复凭据</button></form>"##,
            csrf = escape(&csrf)
        )
    } else {
        String::new()
    };

    let _ = write!(
        body,
        r##"<div class="two-col"><div class="stack">
          <section class="card" aria-labelledby="contacts-title"><header class="card-head"><h2 id="contacts-title">恢复联系人</h2><span class="meta">{} 位 &nbsp;·&nbsp; 凭据有效</span></header><div class="form-grid" style-placeholder>{contact_cards}</div></section>
          <section class="card" aria-labelledby="rotation-title"><header class="card-head"><h2 id="rotation-title">轮换申请</h2><span class="meta">{} 条待复核 &nbsp;·&nbsp; {} 条历史</span></header><div class="stack" style-placeholder>{pending_html}{history_html}</div><div class="table-foot-note">凭据只保存摘要；轮换需安全管理员复核，执行后旧凭据立即失效。</div></section>
        </div><div class="stack">
          <div class="dark-side-card"><div class="overline">RECOVERY QUORUM</div><div class="quorum-row"><strong>2 / 2</strong><span>两名联系人<br>先后确认</span></div><p>任一份凭据不能完成恢复；执行成功后两份凭据立即作废，恢复前需重新签发。</p><div class="quorum-pills"><span class="tag">1 小时有效</span><span class="tag">一次性使用</span></div></div>
          <section class="card side-card" aria-labelledby="flow-title"><header class="card-head"><h2 id="flow-title">恢复流程</h2><span class="meta">4 步</span></header><div class="inline-steps"><div class="inline-step"><span class="n">01</span><div><strong>发起轮换</strong><p>系统管理员提交申请与说明。</p></div></div><div class="inline-step"><span class="n">02</span><div><strong>安全复核</strong><p>集团安全管理员批准或拒绝。</p></div></div><div class="inline-step"><span class="n">03</span><div><strong>一次性签发</strong><p>新凭据只在签发页面显示一次。</p></div></div><div class="inline-step"><span class="n">04</span><div><strong>离线保管</strong><p>两名联系人分别封存，不共用渠道。</p></div></div></div></section>
          <div class="callout amber"><strong>执行恢复后凭据立即作废</strong><p>下一次恢复前必须重新签发；旧凭据不可复用，也不可在日志中恢复。</p></div>
        </div></div>"##,
        contacts.len(),
        if pending.is_some() { 1 } else { 0 },
        history.len(),
        contact_cards = contact_cards,
        pending_html = pending_html,
        history_html = history_html,
    );
    body = body.replace(" style-placeholder", "");
    shell(
        session,
        false,
        "/console/recovery-rotation",
        "14 / CONTINUITY",
        "恢复凭据",
        "双人离线恢复凭据的签发、轮换与复核；执行后两份凭据立即作废。",
        &header_action,
        &body,
    )
}

pub(super) fn recovery_credentials_authenticated(
    session: &Session,
    issued: &[(String, String)],
    title: &str,
) -> String {
    let mut rows = String::new();
    for (index, (username, credential)) in issued.iter().enumerate() {
        let ordinal = match index {
            0 => "第一位恢复联系人",
            1 => "第二位恢复联系人",
            _ => "恢复联系人",
        };
        let _ = write!(
            rows,
            r##"<div class="cred-row"><div class="cred-head"><strong>{username}</strong><span>{ordinal} · 仅显示一次</span></div><div class="cred-box"><div><small>RECOVERY CREDENTIAL · 一人一份</small><code id="recovery-cred-{index}">{credential}</code></div><button class="btn-on-dark" type="button" data-copy="#recovery-cred-{index}">复制</button></div></div>"##,
            username = escape(username),
            ordinal = ordinal,
            index = index,
            credential = escape(credential),
        );
    }
    let body = format!(
        r##"<div class="two-col"><div class="stack"><section class="card" aria-labelledby="issued-title"><div class="card-body" style-placeholder>
          <div class="banner banner-danger"><strong>仅显示一次</strong><span>离开或刷新后无法再次查看，服务端只保存摘要。</span></div>
          <h2 class="credential-title" id="issued-title" style-placeholder>新的恢复凭据</h2>
          <p class="hint">请分别交给两位联系人离线保管；不要通过同一个渠道发送两份凭据。</p>
          {rows}
          <div class="actions"><label class="check"><input type="checkbox" name="delivered" value="yes"> 我已分别交付两位联系人并离线保管</label></div>
          <div class="actions"><a class="btn btn-primary" href="/console/recovery-rotation"><span>我已交付，返回恢复凭据页</span><span aria-hidden="true">→</span></a><button class="btn secondary" type="button" data-copy-all=".cred-box code">复制全部</button></div>
        </div></section></div>
        <div class="stack"><div class="dark-side-card"><div class="overline">交付须知</div><h3>双人保管，<br>分别封存。</h3><div class="dark-steps">
          <div class="dark-step"><span class="n">01</span><div><strong>不同渠道交付</strong><p>分别当面或经独立安全渠道交给两位联系人，不合并转发。</p></div></div>
          <div class="dark-step"><span class="n">02</span><div><strong>不进入协作工具</strong><p>不要粘贴到聊天、工单、邮件草稿或共享文档。</p></div></div>
          <div class="dark-step"><span class="n">03</span><div><strong>离线保管</strong><p>打印封存或存入独立密码管理器，不与登录口令同处。</p></div></div>
        </div><p class="dark-warning">旧的恢复凭据已立即失效。<br>下一次恢复前，需要重新签发。</p><small>TRIAD GOVERNANCE / RECOVERY</small></div></div></div>"##,
        rows = rows,
    );
    let body = body.replace(" style-placeholder", "");
    shell(
        session,
        false,
        "/console/recovery-rotation",
        "14 / CONTINUITY",
        title,
        "轮换已批准。新凭据只在当前页面显示一次，请交给两名恢复联系人分别离线保管。",
        "",
        &body,
    )
}

pub(super) fn recovery_credentials(issued: &[(String, String)]) -> String {
    let mut rows = String::new();
    for (username, credential) in issued {
        let _ = write!(
            rows,
            r##"<div class="cred-row"><div class="cred-box"><div class="cred-main"><span>{username}</span><code>{credential}</code></div><button class="btn-on-dark" type="button" data-copy=".cred-main code">复制</button></div></div>"##,
            username = escape(username),
            credential = escape(credential),
        );
    }
    let body = format!(
        r##"{bar}<main id="main" class="center-page"><section class="card center-card" aria-labelledby="recovery-cred-title">
          <div class="banner banner-danger"><strong>仅显示一次</strong><span>离开或刷新后无法再次查看，服务端只保存摘要。</span></div>
          <div class="overline">INITIALIZATION / RECOVERY</div>
          <h1 id="recovery-cred-title">恢复凭据</h1>
          <p class="lead">请把两份恢复凭据分别交给两位恢复联系人离线保管。凭据仅显示一次，服务端只保存摘要。</p>
          {rows}
          <div class="center-actions"><a class="btn btn-primary" href="/console/login"><span>前往登录</span><span aria-hidden="true">→</span></a><button class="btn secondary" type="button" data-copy-all=".cred-box code">复制全部</button></div>
        </section><div class="center-foot">TRIAD GOVERNANCE&nbsp;&nbsp;/&nbsp;&nbsp;INITIALIZATION</div></main>"##,
        bar = public_bar("初始化 / 恢复凭据", "/console/login"),
        rows = rows,
    );
    document("恢复凭据", &body)
}

pub(super) fn recovery_request_created(request_id: &str) -> String {
    let body = format!(
        r##"{bar}<main id="main" class="center-page"><section class="card center-card" aria-labelledby="request-title">
          <div class="overline">RECOVERY REQUEST / 01 CREATED</div>
          <h1 id="request-title">恢复请求已创建</h1>
          <p class="lead">把请求标识交给另一名恢复联系人。请求一小时内有效。</p>
          <div class="stepper"><div class="step-item done"><span class="step-dot" aria-hidden="true">✓</span>01 发起请求 · 已完成</div><div class="step-line"></div><div class="step-item"><span class="step-dot">2</span>02 另一名联系人确认 · 等待中</div></div>
          <div class="request-id-box"><div class="req-main"><span>恢复请求标识</span><code>{request_id}</code><small>请交给另一名恢复联系人，在第二步表单中填写。</small></div><button class="btn secondary sm" type="button" data-copy=".req-main code">复制请求标识</button></div>
          <div class="rule"></div>
          <dl class="ledger">
            <div><dt>恢复类型</dt><dd>恢复登录能力 / 补任岗位（由请求指定）</dd></div>
            <div><dt>发起联系人</dt><dd>第一名恢复联系人</dd></div>
            <div><dt>下一步</dt><dd>另一名恢复联系人确认</dd></div>
            <div><dt>有效期至</dt><dd>创建后 1 小时内有效</dd></div>
          </dl>
          <div class="callout sand"><strong>此时尚未执行任何更改。</strong><p>另一名联系人确认后恢复才会生效，两份恢复凭据同时作废。<br>下一份恢复前需要重新签发凭据。</p></div>
          <div class="center-actions"><a class="btn btn-primary" href="/recovery"><span>返回离线恢复</span><span aria-hidden="true">→</span></a><button class="btn secondary" type="button" data-copy=".req-main code">复制请求标识</button></div>
        </section><div class="center-foot">33TRIAD GOVERNANCE&nbsp;&nbsp;/&nbsp;&nbsp;OFFLINE RECOVERY</div></main>"##,
        bar = public_bar("离线恢复 / 第一步已完成", "/console/login"),
        request_id = escape(request_id),
    );
    document("恢复请求已创建", &body)
}

pub(super) fn recovery_applied(result: &str) -> String {
    let body = format!(
        r##"{bar}<main id="main" class="center-page"><section class="card center-card" aria-labelledby="applied-title">
          <div class="applied-top"><span class="applied-check" aria-hidden="true">✓</span><div><div class="overline">RECOVERY / 02 APPLIED</div><h1 id="applied-title">恢复已执行</h1></div></div>
          <p class="lead">恢复动作已由两名恢复联系人先后确认并执行。若结果中包含新口令，请立即离线保存；离开页面后无法再次查看。</p>
          <div class="result-box"><div class="tag-line">执行结果 · RESULT</div><div class="result"><code>{result}</code></div><dl><div style-placeholder><dt>确认方式</dt><dd>两名恢复联系人先后确认</dd></div><div><dt>凭据状态</dt><dd>两份凭据已使用并作废</dd></div></dl></div>
          <div class="callout amber"><strong>两份恢复凭据已使用并作废</strong><p>下一次离线恢复前，需要由系统管理员发起并完成恢复凭据轮换。<br>本次执行已写入审计记录，可由审计管理员查证。</p></div>
          <div class="center-actions"><a class="btn btn-primary" href="/console/login"><span>前往登录</span><span aria-hidden="true">→</span></a><a class="text-link" href="/recovery"><span>返回离线恢复首页</span><span aria-hidden="true">→</span></a></div>
          <p class="hint" style-placeholder>如果这不是你授权的恢复，请立即联系部署负责人并检查审计记录。</p>
        </section><div class="center-foot">34TRIAD GOVERNANCE&nbsp;&nbsp;/&nbsp;&nbsp;OFFLINE RECOVERY</div></main>"##,
        bar = public_bar("离线恢复 / 第二步已完成", "/console/login"),
        result = escape(result),
    );
    let body = body.replace(" style-placeholder", "");
    document("恢复已执行", &body)
}
