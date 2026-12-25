use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use triad_governance::{api, console, identity, operations, scim, sso, store};
use uuid::Uuid;

const ORIGIN: &str = "http://127.0.0.1:18763";
const SETUP_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";

fn build_app(pool: PgPool) -> Router {
    console::router_with_config(pool.clone(), ORIGIN, Some(SETUP_TOKEN))
        .unwrap()
        .merge(api::router(pool.clone()))
        .merge(operations::router(pool.clone()))
        .merge(identity::router(pool.clone()))
        .merge(sso::router(pool.clone()))
        .merge(scim::router(pool))
}

fn workspace_manifest(pushdown: Option<Value>) -> Value {
    let mut action = json!({"id": "workspace.read", "resource_type": "workspace"});
    if let Some(pushdown) = pushdown {
        action["pushdown"] = pushdown;
    }
    json!({
        "actions": [action],
        "resource_types": [{
            "id": "workspace",
            "attributes": [
                {"name": "id", "type": "string", "source": "state", "nullable": false},
                {"name": "organization_id", "type": "uuid", "source": "state", "nullable": true},
                {"name": "owner_subject", "type": "string", "source": "state", "nullable": false},
                {"name": "active_member", "type": "boolean", "source": "state", "nullable": false},
                {"name": "active", "type": "boolean", "source": "state", "nullable": false}
            ]
        }]
    })
}

fn full_pushdown() -> Value {
    json!({
        "attributes": ["id", "organization_id", "owner_subject", "active_member", "active"],
        "ops": ["eq", "in", "eq_subject"]
    })
}

async fn install_manifest(pool: &PgPool, app_id: &str, manifest: &Value) {
    let publisher: Uuid = sqlx::query_scalar("SELECT id FROM person ORDER BY username LIMIT 1")
        .fetch_one(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO application_capability (application_id, version, manifest, published_by)
         VALUES ($1, (SELECT coalesce(max(version), 0) + 1 FROM application_capability WHERE application_id = $1), $2, $3)",
    )
    .bind(app_id)
    .bind(manifest)
    .bind(publisher)
    .execute(pool)
    .await
    .unwrap();
}

async fn install_workspace_manifest(pool: &PgPool, app_id: &str) {
    install_manifest(pool, app_id, &workspace_manifest(Some(full_pushdown()))).await;
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", pct_encode(k), pct_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn pct_encode(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

async fn get(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
) -> (StatusCode, Option<String>, String) {
    let mut req = Request::get(path);
    if let Some(cookie) = cookie {
        req = req.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = String::from_utf8(
        to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    (status, location, body)
}

async fn post_form(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
    origin: Option<&str>,
    fields: &[(&str, &str)],
) -> (StatusCode, Option<String>, Option<String>, String) {
    let mut req =
        Request::post(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(cookie) = cookie {
        req = req.header(header::COOKIE, cookie);
    }
    if let Some(origin) = origin {
        req = req.header(header::ORIGIN, origin);
    }
    let mut encoded = form_encode(fields);
    if !fields.iter().any(|(key, _)| *key == "confirm") {
        encoded.push_str("&confirm=yes");
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::from(encoded)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let set_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::to_owned);
    let body = String::from_utf8(
        to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    (status, location, set_cookie, body)
}

fn extract_between<'a>(haystack: &'a str, start: &str, end: &str) -> &'a str {
    let rest = haystack
        .split_once(start)
        .unwrap_or_else(|| panic!("missing marker {start}"))
        .1;
    rest.split_once(end)
        .unwrap_or_else(|| panic!("missing end marker {end}"))
        .0
}

fn extract_csrf(html: &str) -> String {
    extract_between(html, r#"name="csrf" value=""#, r#"""#).to_owned()
}

fn extract_op_id(location: &str) -> Uuid {
    let raw = extract_between(location, "id=", "&");
    Uuid::parse_str(raw).unwrap()
}

async fn login(app: &Router, username: &str, password: &str, role: &str) -> (String, String) {
    let (status, location, cookie, _) = post_form(
        app,
        "/console/login",
        None,
        Some(ORIGIN),
        &[
            ("username", username),
            ("password", password),
            ("role", role),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    (cookie.unwrap(), location.unwrap())
}

fn assertion(key: &Ed25519KeyPair, issuer: &str, app_id: &str, sub: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": issuer, "aud": app_id, "sub": sub, "iat": now, "exp": now + 60
        }))
        .unwrap(),
    );
    let signature = URL_SAFE_NO_PAD.encode(key.sign(payload.as_bytes()));
    format!("{payload}.{signature}")
}

async fn decision_post(
    app: &Router,
    path: &str,
    credential: &str,
    signed: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(format!("/v1/decisions/{path}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {credential}"))
                .header("x-triad-identity", signed)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn facts(id: &str, active_member: bool) -> Value {
    json!({
        "action": "workspace.read",
        "resource": {
            "id": id,
            "organization_id": null,
            "owner_subject": "owner-sub",
            "active_member": active_member,
            "active": true
        }
    })
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn strict_mode_full_console_to_runtime_decision_loop(pool: PgPool) {
    let app = build_app(pool.clone());

    // 1. Setup via console
    let (status, location, _) = get(&app, "/console", None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location.as_deref(), Some("/console/setup"));

    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "独立验收集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Duplicate setup rejected
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "Duplicate"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // 2. System admin creates org & person, checks isolation and CSRF
    let (sys_cookie, sys_home) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    assert_eq!(sys_home, "/console/people");
    assert_eq!(
        get(&app, "/console/audit", Some(&sys_cookie)).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(&app, "/console/appointments", Some(&sys_cookie))
            .await
            .0,
        StatusCode::OK
    );

    let (status, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    assert_eq!(status, StatusCode::OK);
    let sys_csrf = extract_csrf(&people_html);

    // Bad origin & bad CSRF rejected
    assert_eq!(
        post_form(
            &app,
            "/console/organizations",
            Some(&sys_cookie),
            Some("https://evil.invalid"),
            &[("csrf", &sys_csrf), ("name", "BadOrg"), ("parent_id", "")],
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_form(
            &app,
            "/console/organizations",
            Some(&sys_cookie),
            Some(ORIGIN),
            &[("csrf", "invalid"), ("name", "BadOrg"), ("parent_id", "")],
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    let (status, location, _, _) = post_form(
        &app,
        "/console/organizations",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("name", "华东分公司"),
            ("parent_id", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/console/people?notice=org_added")
    );
    let org_id: Uuid = sqlx::query_scalar("SELECT id FROM organization WHERE name = '华东分公司'")
        .fetch_one(&pool)
        .await
        .unwrap();

    let (status, location, _, _) = post_form(
        &app,
        "/console/people",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("username", "li-ming"),
            ("organization", &org_id.to_string()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location.as_deref(), Some("/console/people?added=1"));
    let person_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'li-ming'")
        .fetch_one(&pool)
        .await
        .unwrap();

    // 3. System admin registers demo-app and checks one-time credential
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey_b64 = URL_SAFE_NO_PAD.encode(keypair.public_key());

    let (status, _, _, cred_html) = post_form(
        &app,
        "/console/applications",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("id", "demo-app"),
            ("issuer", "demo-backend"),
            ("signing_public_key", &pubkey_b64),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let credential =
        extract_between(&cred_html, r#"id="issued-credential">"#, "</code>").to_owned();
    assert_eq!(credential.len(), 43);

    // Navigating back to /console/applications never displays the credential again
    let (status, _, apps_html) = get(&app, "/console/applications", Some(&sys_cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!apps_html.contains(&credential));
    assert!(apps_html.contains("demo-app"));

    // Publish the application's capability manifest; without it decisions and grants are closed.
    install_workspace_manifest(&pool, "demo-app").await;

    // Bind identity usr-liming -> li-ming on demo-app
    let (status, location, _, _) = post_form(
        &app,
        "/console/identities",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "demo-app"),
            ("subject", "usr-liming"),
            ("person_id", &person_id.to_string()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/console/applications?notice=identity_bound")
    );

    // 4. Submit authorization requests (R1 allow ws-alpha, R2 allow active_member, R3 deny ws-gamma, R4 withdraw, R5 reject)
    let submit_rule = |effect: &'static str,
                       attribute: &'static str,
                       op: &'static str,
                       value: &'static str,
                       reason: &'static str| {
        let app = app.clone();
        let sys_cookie = sys_cookie.clone();
        let sys_csrf = sys_csrf.clone();
        let person_str = person_id.to_string();
        async move {
            let (status, location, _, _) = post_form(
                &app,
                "/console/authorizations",
                Some(&sys_cookie),
                Some(ORIGIN),
                &[
                    ("csrf", &sys_csrf),
                    ("application_id", "demo-app"),
                    ("person_id", &person_str),
                    ("action", "workspace.read"),
                    ("effect", effect),
                    ("condition_attribute", attribute),
                    ("condition_op", op),
                    ("condition_value", value),
                    ("reason", reason),
                ],
            )
            .await;
            assert_eq!(status, StatusCode::SEE_OTHER);
            extract_op_id(&location.unwrap())
        }
    };

    let r1 = submit_rule("allow", "id", "eq", "ws-alpha", "项目只读").await;
    let r2 = submit_rule("allow", "active_member", "eq", "true", "成员可读").await;
    let r3 = submit_rule("deny", "id", "eq", "ws-gamma", "显式禁止涉密区").await;
    let r4 = submit_rule("allow", "id", "eq", "ws-beta", "误提待撤回").await;
    let r5 = submit_rule("allow", "id", "eq", "ws-delta", "超范围待拒绝").await;

    // System admin cannot approve own request
    assert_eq!(
        post_form(
            &app,
            &format!("/console/approvals/{r1}/approve"),
            Some(&sys_cookie),
            Some(ORIGIN),
            &[("csrf", &sys_csrf), ("decision_reason", "self")],
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    // System admin withdraws R4
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/approvals/{r4}/withdraw"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf), ("decision_reason", "撤回测试")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=withdrawn"));

    // Runtime check BEFORE approval: denied
    let signed = assertion(&keypair, "demo-backend", "demo-app", "usr-liming");
    let (status, res) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        facts("ws-alpha", false),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(res["allowed"], false);
    assert_eq!(res["reason"], "no_matching_allow");

    // 5. Security admin logs in -> lands on /console/approvals, reviews & approves R1, R2, R3 and rejects R5
    let (sec_cookie, sec_home) =
        login(&app, "security", "security-pass-1234", "security_admin").await;
    assert_eq!(sec_home, "/console/approvals");
    assert_eq!(
        get(&app, "/console/people", Some(&sec_cookie)).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, _, inbox_html) = get(
        &app,
        &format!("/console/approvals?id={r1}"),
        Some(&sec_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(inbox_html.contains("变更前"));
    assert!(inbox_html.contains("拟变更后"));
    assert!(inbox_html.contains("ws-alpha"));
    let sec_csrf = extract_csrf(&inbox_html);

    for (op, note) in [(r1, "核对无误"), (r2, "同意成员规则"), (r3, "确认禁止规则")]
    {
        let (status, location, _, _) = post_form(
            &app,
            &format!("/console/approvals/{op}/approve"),
            Some(&sec_cookie),
            Some(ORIGIN),
            &[("csrf", &sec_csrf), ("decision_reason", note)],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert!(location.unwrap().contains("notice=applied"));
    }

    // Double approval returns 409 Conflict
    assert_eq!(
        post_form(
            &app,
            &format!("/console/approvals/{r1}/approve"),
            Some(&sec_cookie),
            Some(ORIGIN),
            &[("csrf", &sec_csrf), ("decision_reason", "repeat")],
        )
        .await
        .0,
        StatusCode::CONFLICT
    );

    // Reject R5
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/approvals/{r5}/reject"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "不在授权范围")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=rejected"));

    // 6. Runtime check & filter AFTER approval
    let (_, alpha) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        facts("ws-alpha", false),
    )
    .await;
    let (_, beta) =
        decision_post(&app, "check", &credential, &signed, facts("ws-beta", true)).await;
    let (_, gamma) =
        decision_post(&app, "check", &credential, &signed, facts("ws-gamma", true)).await;
    let (_, filter) = decision_post(
        &app,
        "filter",
        &credential,
        &signed,
        json!({"action": "workspace.read"}),
    )
    .await;
    assert_eq!(alpha["allowed"], true);
    assert_eq!(beta["allowed"], true);
    assert_eq!(gamma["allowed"], false);
    assert_eq!(gamma["reason"], "explicit_deny");
    assert_eq!(
        filter["authorization_version"],
        alpha["authorization_version"]
    );
    assert_eq!(filter["filter"]["allow"].as_array().unwrap().len(), 2);
    assert_eq!(filter["filter"]["deny"].as_array().unwrap().len(), 1);

    // 7. Failure, Revocation, and Retry
    let r_dup = submit_rule("allow", "id", "eq", "ws-alpha", "重复申请测试失败与重试").await;
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/approvals/{r_dup}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "触发冲突失败")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=failed"));
    let (_, _, failed_html) = get(
        &app,
        &format!("/console/approvals?id={r_dup}"),
        Some(&sec_cookie),
    )
    .await;
    assert!(failed_html.contains("相同的授权规则已存在"));
    assert!(failed_html.contains("重试执行"));

    // Revoke R1's active rule -> ws-alpha immediately denied
    let r1_rule_id: Uuid =
        sqlx::query_scalar("SELECT rule_id FROM governance_approval WHERE operation_id = $1")
            .bind(r1)
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/authorizations/{r1_rule_id}/revoke"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf), ("return_to", "approval")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        location
            .unwrap()
            .contains(&format!("id={r1}&notice=revoked"))
    );

    let (_, alpha_after_revoke) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        facts("ws-alpha", false),
    )
    .await;
    assert_eq!(alpha_after_revoke["allowed"], false);
    assert_eq!(alpha_after_revoke["reason"], "no_matching_allow");

    // Retry R_dup now that conflicting rule is gone -> succeeds and ws-alpha allowed again!
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/approvals/{r_dup}/retry"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=retried_applied"));
    let (_, alpha_after_retry) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        facts("ws-alpha", false),
    )
    .await;
    assert_eq!(alpha_after_retry["allowed"], true);

    // 8. Disable person (self-disable rejected, target disable immediately blocks decisions)
    let manager_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'manager'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        post_form(
            &app,
            &format!("/console/people/{manager_id}/disable"),
            Some(&sys_cookie),
            Some(ORIGIN),
            &[("csrf", &sys_csrf)],
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/people/{person_id}/disable"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/console/people?notice=person_disabled")
    );
    let (_, disabled_decision) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        facts("ws-alpha", false),
    )
    .await;
    assert_eq!(disabled_decision["allowed"], false);
    assert_eq!(disabled_decision["reason"], "account_inactive");

    // 9. Audit admin verifies same operation_id timeline, read-only inbox, and audited export
    let (aud_cookie, aud_home) = login(&app, "auditor", "auditor-pass-1234", "audit_admin").await;
    assert_eq!(aud_home, "/console/audit");
    assert_eq!(
        get(&app, "/console/people", Some(&aud_cookie)).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(&app, "/console/applications", Some(&aud_cookie))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, _, aud_inbox) = get(
        &app,
        &format!("/console/approvals?id={r1}"),
        Some(&aud_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let aud_csrf = extract_csrf(&aud_inbox);
    assert!(aud_inbox.contains(&format!("/console/audit?operation_id={r1}")));
    assert!(aud_inbox.contains("governance.request_submitted"));
    assert!(aud_inbox.contains("governance.request_approved"));
    assert!(aud_inbox.contains("governance.request_applied"));
    assert!(aud_inbox.contains("grant.revoked"));
    // Audit admin cannot write to approvals
    assert_eq!(
        post_form(
            &app,
            &format!("/console/approvals/{r_dup}/retry"),
            Some(&aud_cookie),
            Some(ORIGIN),
            &[("csrf", &aud_csrf)],
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    // Filter audit by operation_id and export CSV + JSONL
    let (status, _, aud_op_html) = get(
        &app,
        &format!("/console/audit?operation_id={r1}"),
        Some(&aud_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(aud_op_html.contains("governance.request_submitted"));
    assert!(aud_op_html.contains("grant.revoked"));

    let (status, _, csv_body) = get(
        &app,
        "/console/audit/export?application_id=demo-app&format=csv",
        Some(&aud_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        csv_body.starts_with(
            "id,occurred_at_utc,event_type,actor,target,authorization_version,details"
        )
    );
    assert!(csv_body.contains("application.registered"));
    assert!(csv_body.contains("decision.checked"));
    assert!(!csv_body.contains(&credential));
    assert!(!csv_body.contains("manager-pass-1234"));

    let (status, _, jsonl_body) = get(
        &app,
        "/console/audit/export?application_id=demo-app&format=jsonl",
        Some(&aud_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!jsonl_body.trim().is_empty());
    for line in jsonl_body.lines() {
        let parsed: Value = serde_json::from_str(line).unwrap();
        assert!(parsed.get("event_type").is_some());
    }

    let export_audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_event WHERE event_type = 'console.audit_exported'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(export_audits, 2);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn relaxed_mode_same_person_cross_role_review_is_audited(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "宽松模式集团"),
            ("mode", "relaxed"),
            ("system_admin", "solo"),
            ("system_password", "solo-pass-12345"),
            ("security_admin", "solo"),
            ("security_password", "solo-pass-12345"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "solo", "solo-pass-12345", "system_admin").await;
    let (_, _, html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&html);
    let _ = post_form(
        &app,
        "/console/people",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("username", "alice"),
            ("organization", ""),
        ],
    )
    .await;
    let alice_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'alice'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey_b64 = URL_SAFE_NO_PAD.encode(keypair.public_key());
    let (status, _, _, _) = post_form(
        &app,
        "/console/applications",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("id", "app-relaxed"),
            ("issuer", "app-relaxed-iss"),
            ("signing_public_key", &pubkey_b64),
            ("capability", "1"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    install_workspace_manifest(&pool, "app-relaxed").await;
    let (status, location, _, _) = post_form(
        &app,
        "/console/authorizations",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-relaxed"),
            ("person_id", &alice_id.to_string()),
            ("action", "workspace.read"),
            ("effect", "allow"),
            ("condition_attribute", "id"),
            ("condition_op", "eq"),
            ("condition_value", "ws-1"),
            ("reason", "宽松跨岗位测试"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let op_id = extract_op_id(&location.unwrap());

    // Same person logs in as security_admin and approves own submission
    let (sec_cookie, _) = login(&app, "solo", "solo-pass-12345", "security_admin").await;
    let (_, _, detail_html) = get(
        &app,
        &format!("/console/approvals?id={op_id}"),
        Some(&sec_cookie),
    )
    .await;
    assert!(detail_html.contains("宽松模式提示"));
    let sec_csrf = extract_csrf(&detail_html);
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/approvals/{op_id}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "跨岗位复核通过")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=applied"));

    let (_, _, after_html) = get(
        &app,
        &format!("/console/approvals?id={op_id}"),
        Some(&sec_cookie),
    )
    .await;
    assert!(after_html.contains("同人跨岗位复核（宽松模式）"));

    let cross_flag: bool = sqlx::query_scalar(
        "SELECT same_person_cross_role FROM governance_approval WHERE operation_id = $1",
    )
    .bind(op_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(cross_flag);

    let audit_cross: bool = sqlx::query_scalar(
        "SELECT (details->>'same_person_cross_role')::boolean FROM audit_event
         WHERE event_type = 'governance.request_approved' AND target = $1",
    )
    .bind(op_id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(audit_cross);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn strict_mode_appointment_change_loop(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "任命变更集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&people_html);
    for username in ["deputy", "backup"] {
        let (status, _, _, _) = post_form(
            &app,
            "/console/people",
            Some(&sys_cookie),
            Some(ORIGIN),
            &[
                ("csrf", &sys_csrf),
                ("username", username),
                ("organization", ""),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }
    let person_id = |username: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM person WHERE username = $1")
                .bind(username)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let deputy_id = person_id("deputy").await;
    let backup_id = person_id("backup").await;
    let manager_id = person_id("manager").await;

    let (_, _, appointments_html) = get(&app, "/console/appointments", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&appointments_html);

    // Strict mode refuses concurrent roles
    let (status, _, _, _) = post_form(
        &app,
        "/console/appointments",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("role", "security_admin"),
            ("person_id", &manager_id.to_string()),
            ("password", ""),
            ("reason", "兼任测试"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A person who already has a console account must not get a new password here
    let (status, _, _, _) = post_form(
        &app,
        "/console/appointments",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("role", "audit_admin"),
            ("person_id", &manager_id.to_string()),
            ("password", "manager-pass-1234"),
            ("reason", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // A person without a console account needs an initial password
    let (status, _, _, _) = post_form(
        &app,
        "/console/appointments",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("role", "audit_admin"),
            ("person_id", &deputy_id.to_string()),
            ("password", ""),
            ("reason", "缺少口令"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let (status, location, _, _) = post_form(
        &app,
        "/console/appointments",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("role", "audit_admin"),
            ("person_id", &deputy_id.to_string()),
            ("password", "deputy-pass-1234"),
            ("reason", "岗位轮换"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=submitted"));

    // A second pending change for the same role is refused
    let (status, _, _, _) = post_form(
        &app,
        "/console/appointments",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("role", "audit_admin"),
            ("person_id", &backup_id.to_string()),
            ("password", "backup-pass-1234"),
            ("reason", "重复提交"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // The current holder keeps access until the change is approved
    let (old_audit_cookie, _) = login(&app, "auditor", "auditor-pass-1234", "audit_admin").await;
    assert_eq!(
        get(&app, "/console/audit", Some(&old_audit_cookie)).await.0,
        StatusCode::OK
    );

    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, sec_html) = get(&app, "/console/appointments", Some(&sec_cookie)).await;
    let sec_csrf = extract_csrf(&sec_html);
    let op_id: Uuid = sqlx::query_scalar(
        "SELECT operation_id FROM appointment_change WHERE role = 'audit_admin' AND status = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/appointments/{op_id}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "核对无误")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=applied"));

    let holder: Uuid = sqlx::query_scalar(
        "SELECT person_id FROM appointment WHERE role = 'audit_admin' AND organization_id IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(holder, deputy_id);

    // The outgoing holder loses the role immediately
    let (status, location, _) = get(&app, "/console/audit", Some(&old_audit_cookie)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location.as_deref(), Some("/console/login"));

    let (deputy_cookie, deputy_home) =
        login(&app, "deputy", "deputy-pass-1234", "audit_admin").await;
    assert_eq!(deputy_home, "/console/audit");
    assert_eq!(
        get(&app, "/console/audit", Some(&deputy_cookie)).await.0,
        StatusCode::OK
    );

    let events: Vec<String> = sqlx::query_scalar(
        "SELECT event_type FROM audit_event WHERE details->>'operation_id' = $1",
    )
    .bind(op_id.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    for expected in [
        "appointment.change_submitted",
        "appointment.change_approved",
        "appointment.changed",
    ] {
        assert!(events.iter().any(|event| event == expected), "{expected}");
    }

    // The requester can withdraw a pending change
    let (status, _, _, _) = post_form(
        &app,
        "/console/appointments",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("role", "system_admin"),
            ("person_id", &backup_id.to_string()),
            ("password", "backup-pass-1234"),
            ("reason", "撤回测试"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let withdraw_id: Uuid = sqlx::query_scalar(
        "SELECT operation_id FROM appointment_change WHERE role = 'system_admin' AND status = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/appointments/{withdraw_id}/withdraw"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=withdrawn"));
    let status_after: String =
        sqlx::query_scalar("SELECT status FROM appointment_change WHERE operation_id = $1")
            .bind(withdraw_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status_after, "withdrawn");
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn relaxed_mode_appointment_concurrent_role_cross_review(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "宽松任命集团"),
            ("mode", "relaxed"),
            ("system_admin", "solo"),
            ("system_password", "solo-pass-12345"),
            ("security_admin", "solo"),
            ("security_password", "solo-pass-12345"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "solo", "solo-pass-12345", "system_admin").await;
    let (_, _, html) = get(&app, "/console/appointments", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&html);
    let solo_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'solo'")
        .fetch_one(&pool)
        .await
        .unwrap();

    // Relaxed mode allows the same person to take a second role
    let (status, location, _, _) = post_form(
        &app,
        "/console/appointments",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("role", "audit_admin"),
            ("person_id", &solo_id.to_string()),
            ("password", ""),
            ("reason", "宽松兼任"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=submitted"));
    let op_id: Uuid = sqlx::query_scalar(
        "SELECT operation_id FROM appointment_change WHERE role = 'audit_admin' AND status = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    // The same person reviews their own request through the security role
    let (sec_cookie, _) = login(&app, "solo", "solo-pass-12345", "security_admin").await;
    let (_, _, sec_html) = get(&app, "/console/appointments", Some(&sec_cookie)).await;
    let sec_csrf = extract_csrf(&sec_html);
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/appointments/{op_id}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "跨岗位复核通过")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=applied"));

    let holder: Uuid = sqlx::query_scalar(
        "SELECT person_id FROM appointment WHERE role = 'audit_admin' AND organization_id IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(holder, solo_id);

    let cross_flag: bool = sqlx::query_scalar(
        "SELECT same_person_cross_role FROM appointment_change WHERE operation_id = $1",
    )
    .bind(op_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(cross_flag);

    let audit_cross: bool = sqlx::query_scalar(
        "SELECT (details->>'same_person_cross_role')::boolean FROM audit_event
         WHERE event_type = 'appointment.change_approved' AND target = $1",
    )
    .bind(op_id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(audit_cross);

    let (_, _, after_html) = get(&app, "/console/appointments", Some(&sec_cookie)).await;
    assert!(after_html.contains("同人跨岗位"));
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn mode_change_to_strict_requires_conflict_free_appointments(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "模式变更集团"),
            ("mode", "relaxed"),
            ("system_admin", "solo"),
            ("system_password", "solo-pass-12345"),
            ("security_admin", "solo"),
            ("security_password", "solo-pass-12345"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "solo", "solo-pass-12345", "system_admin").await;
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&people_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/people",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("username", "deputy"),
            ("organization", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let deputy_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'deputy'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let solo_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'solo'")
        .fetch_one(&pool)
        .await
        .unwrap();

    let (_, _, html) = get(&app, "/console/appointments", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&html);

    // Switching to strict is refused while one person holds two roles
    let (status, _, _, _) = post_form(
        &app,
        "/console/mode",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("mode", "strict"),
            ("reason", "收紧复核"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(html.contains("存在重叠范围的兼任任命"));

    // Hand the security role to a separate person to clear the conflict
    let (status, location, _, _) = post_form(
        &app,
        "/console/appointments",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("role", "security_admin"),
            ("person_id", &deputy_id.to_string()),
            ("password", "deputy-pass-1234"),
            ("reason", "解除兼任"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=submitted"));
    let appointment_op: Uuid = sqlx::query_scalar(
        "SELECT operation_id FROM appointment_change WHERE role = 'security_admin' AND status = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (sec_cookie, _) = login(&app, "solo", "solo-pass-12345", "security_admin").await;
    let (_, _, sec_html) = get(&app, "/console/appointments", Some(&sec_cookie)).await;
    let sec_csrf = extract_csrf(&sec_html);
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/appointments/{appointment_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "解除兼任")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // The mode change is now submittable, and only one may be pending
    let (status, location, _, _) = post_form(
        &app,
        "/console/mode",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("mode", "strict"),
            ("reason", "收紧复核"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=mode_submitted"));
    let (status, _, _, _) = post_form(
        &app,
        "/console/mode",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("mode", "relaxed"),
            ("reason", "重复提交"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let mode_op: Uuid =
        sqlx::query_scalar("SELECT operation_id FROM mode_change WHERE status = 'pending'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (deputy_cookie, _) = login(&app, "deputy", "deputy-pass-1234", "security_admin").await;
    let (_, _, deputy_html) = get(&app, "/console/appointments", Some(&deputy_cookie)).await;
    let deputy_csrf = extract_csrf(&deputy_html);
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/mode/{mode_op}/approve"),
        Some(&deputy_cookie),
        Some(ORIGIN),
        &[("csrf", &deputy_csrf), ("decision_reason", "冲突已消除")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=mode_applied"));

    let mode: String = sqlx::query_scalar("SELECT governance_mode FROM installation")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(mode, "strict");

    let events: Vec<String> = sqlx::query_scalar(
        "SELECT event_type FROM audit_event WHERE details->>'operation_id' = $1",
    )
    .bind(mode_op.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    for expected in [
        "governance_mode.change_submitted",
        "governance_mode.change_approved",
        "installation.mode_changed",
    ] {
        assert!(events.iter().any(|event| event == expected), "{expected}");
    }

    // The new mode is enforced immediately: concurrent roles are refused again
    let (status, _, _, _) = post_form(
        &app,
        "/console/appointments",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("role", "audit_admin"),
            ("person_id", &solo_id.to_string()),
            ("password", ""),
            ("reason", "严格模式兼任"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // The requester can withdraw a pending mode change
    let (status, _, _, _) = post_form(
        &app,
        "/console/mode",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("mode", "relaxed"),
            ("reason", "撤回测试"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let withdraw_op: Uuid =
        sqlx::query_scalar("SELECT operation_id FROM mode_change WHERE status = 'pending'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/mode/{withdraw_op}/withdraw"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=mode_withdrawn"));
    let status_after: String =
        sqlx::query_scalar("SELECT status FROM mode_change WHERE operation_id = $1")
            .bind(withdraw_op)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status_after, "withdrawn");
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn authorization_level_routes_grants_by_configured_level(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "分级授权集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&people_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/people",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("username", "alice"),
            ("organization", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let alice_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'alice'")
        .fetch_one(&pool)
        .await
        .unwrap();

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey_b64 = URL_SAFE_NO_PAD.encode(keypair.public_key());
    let (status, _, _, _) = post_form(
        &app,
        "/console/applications",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("id", "app-levels"),
            ("issuer", "app-levels-iss"),
            ("signing_public_key", &pubkey_b64),
            ("capability", "1"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    install_workspace_manifest(&pool, "app-levels").await;

    let (_, _, auth_html) = get(&app, "/console/authorizations", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&auth_html);
    let grant = |workspace: &'static str, effect: &'static str| {
        let app = app.clone();
        let cookie = sys_cookie.clone();
        let csrf = sys_csrf.clone();
        async move {
            post_form(
                &app,
                "/console/authorizations",
                Some(&cookie),
                Some(ORIGIN),
                &[
                    ("csrf", &csrf),
                    ("application_id", "app-levels"),
                    ("person_id", &alice_id.to_string()),
                    ("action", "workspace.read"),
                    ("effect", effect),
                    ("condition_attribute", "id"),
                    ("condition_op", "eq"),
                    ("condition_value", workspace),
                    ("reason", "分级授权测试"),
                ],
            )
            .await
        }
    };

    // An unconfigured shape stays high risk and goes to review
    let (status, location, _, _) = grant("ws-1", "allow").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("/console/approvals"));

    // The group configures this shape as standard
    let (status, location, _, _) = post_form(
        &app,
        "/console/levels",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-levels"),
            ("action", "workspace.read"),
            ("effect", "allow"),
            ("level", "standard"),
            ("reason", "例行只读授权"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=level_submitted"));

    // Only one level change may be pending
    let (status, _, _, _) = post_form(
        &app,
        "/console/levels",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-levels"),
            ("action", "workspace.read"),
            ("effect", "deny"),
            ("level", "core"),
            ("reason", "重复提交"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A pending level change does not affect routing yet
    let (status, location, _, _) = grant("ws-2", "allow").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("/console/approvals"));

    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, sec_html) = get(&app, "/console/authorizations", Some(&sec_cookie)).await;
    let sec_csrf = extract_csrf(&sec_html);
    let level_op: Uuid = sqlx::query_scalar(
        "SELECT operation_id FROM authorization_level_change WHERE status = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/levels/{level_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=level_applied"));

    let level: String = sqlx::query_scalar(
        "SELECT level FROM authorization_level_policy
         WHERE application_id = 'app-levels' AND action = 'workspace.read' AND effect = 'allow'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(level, "standard");

    // The same shape now applies without review
    let (status, location, _, _) = grant("ws-3", "allow").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=applied_directly"));
    let applied: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM action_grant
         WHERE application_id = 'app-levels' AND person_id = $1
           AND scope->'all'->0->>'attribute' = 'id' AND scope->'all'->0->>'value' = 'ws-3')",
    )
    .bind(alice_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(applied);
    let direct_audit: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM audit_event
         WHERE event_type = 'authorization.applied_directly' AND details->>'level' = 'standard')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(direct_audit);

    // Other shapes still require review
    let (status, location, _, _) = grant("ws-4", "deny").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("/console/approvals"));

    // The requester can withdraw a pending level change
    let (status, _, _, _) = post_form(
        &app,
        "/console/levels",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-levels"),
            ("action", "workspace.read"),
            ("effect", "deny"),
            ("level", "core"),
            ("reason", "撤回测试"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let withdraw_op: Uuid = sqlx::query_scalar(
        "SELECT operation_id FROM authorization_level_change WHERE status = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/levels/{withdraw_op}/withdraw"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=level_withdrawn"));
    let status_after: String =
        sqlx::query_scalar("SELECT status FROM authorization_level_change WHERE operation_id = $1")
            .bind(withdraw_op)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status_after, "withdrawn");
}

async fn login_scoped(
    app: &Router,
    username: &str,
    password: &str,
    role: &str,
    organization: &str,
) -> (String, String) {
    let (status, location, cookie, _) = post_form(
        app,
        "/console/login",
        None,
        Some(ORIGIN),
        &[
            ("username", username),
            ("password", password),
            ("role", role),
            ("organization", organization),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    (cookie.unwrap(), location.unwrap())
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn scoped_appointments_limit_branch_admins(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "机构范围集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&people_html);
    for (name, parent) in [("华东分公司", ""), ("华南分公司", "")] {
        let (status, _, _, _) = post_form(
            &app,
            "/console/organizations",
            Some(&sys_cookie),
            Some(ORIGIN),
            &[("csrf", &sys_csrf), ("name", name), ("parent_id", parent)],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }
    let east_id: Uuid = sqlx::query_scalar("SELECT id FROM organization WHERE name = '华东分公司'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let south_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organization WHERE name = '华南分公司'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        "/console/organizations",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("name", "上海部门"),
            ("parent_id", &east_id.to_string()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let shanghai_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organization WHERE name = '上海部门'")
            .fetch_one(&pool)
            .await
            .unwrap();

    for (username, organization) in [
        ("branch-admin", ""),
        ("branch-security", ""),
        ("member", &east_id.to_string()),
        ("outsider", &south_id.to_string()),
    ] {
        let (status, _, _, _) = post_form(
            &app,
            "/console/people",
            Some(&sys_cookie),
            Some(ORIGIN),
            &[
                ("csrf", &sys_csrf),
                ("username", username),
                ("organization", organization),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }
    let person_id = |username: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM person WHERE username = $1")
                .bind(username)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let branch_admin_id = person_id("branch-admin").await;
    let branch_security_id = person_id("branch-security").await;
    let member_id = person_id("member").await;
    let outsider_id = person_id("outsider").await;

    // Group appoints a system admin scoped to the east branch
    let (_, _, appt_html) = get(&app, "/console/appointments", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&appt_html);
    let (status, location, _, _) = post_form(
        &app,
        "/console/appointments/scoped",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("role", "system_admin"),
            ("organization_id", &east_id.to_string()),
            ("person_id", &branch_admin_id.to_string()),
            ("password", "branch-pass-1234"),
            ("reason", "华东分公司系统管理员"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=submitted"));

    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, sec_html) = get(&app, "/console/appointments", Some(&sec_cookie)).await;
    let sec_csrf = extract_csrf(&sec_html);
    let appoint_op: Uuid = sqlx::query_scalar(
        "SELECT operation_id FROM appointment_change WHERE kind = 'org_appoint' AND status = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/appointments/{appoint_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let branch_appointment: Uuid = sqlx::query_scalar(
        "SELECT id FROM appointment WHERE role = 'system_admin' AND organization_id = $1",
    )
    .bind(east_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // A scoped session sees only its own subtree and cannot reach group-only pages
    let (branch_cookie, _) = login_scoped(
        &app,
        "branch-admin",
        "branch-pass-1234",
        "system_admin",
        &east_id.to_string(),
    )
    .await;
    assert_eq!(
        get(&app, "/console/appointments", Some(&branch_cookie))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(&app, "/console/applications", Some(&branch_cookie))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, _, branch_people_html) = get(&app, "/console/people", Some(&branch_cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(branch_people_html.contains("<code>member</code>"));
    assert!(!branch_people_html.contains("<code>outsider</code>"));

    // Person registration stays inside the branch
    let branch_csrf = extract_csrf(&branch_people_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/people",
        Some(&branch_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &branch_csrf),
            ("username", "no-org"),
            ("organization", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _, _, _) = post_form(
        &app,
        "/console/people",
        Some(&branch_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &branch_csrf),
            ("username", "south-person"),
            ("organization", &south_id.to_string()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _, _) = post_form(
        &app,
        "/console/people",
        Some(&branch_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &branch_csrf),
            ("username", "shanghai-person"),
            ("organization", &shanghai_id.to_string()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // Person organization changes also stay inside the branch scope
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/people/{outsider_id}/organization"),
        Some(&branch_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &branch_csrf),
            ("organization", &east_id.to_string()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/people/{member_id}/organization"),
        Some(&branch_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &branch_csrf),
            ("organization", &south_id.to_string()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/people/{member_id}/organization"),
        Some(&branch_cookie),
        Some(ORIGIN),
        &[("csrf", &branch_csrf), ("organization", "")],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/people/{member_id}/organization"),
        Some(&branch_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &branch_csrf),
            ("organization", &shanghai_id.to_string()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let member_org: Option<Uuid> =
        sqlx::query_scalar("SELECT organization_id FROM person WHERE id = $1")
            .bind(member_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(member_org, Some(shanghai_id));

    // Grants: in-scope people are allowed, out-of-scope targets and conditions are refused
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey_b64 = URL_SAFE_NO_PAD.encode(keypair.public_key());
    let (status, _, _, _) = post_form(
        &app,
        "/console/applications",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("id", "app-branch"),
            ("issuer", "app-branch-iss"),
            ("signing_public_key", &pubkey_b64),
            ("capability", "1"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    install_workspace_manifest(&pool, "app-branch").await;

    let (_, _, branch_auth_html) = get(&app, "/console/authorizations", Some(&branch_cookie)).await;
    let branch_csrf = extract_csrf(&branch_auth_html);
    let (status, location, _, _) = post_form(
        &app,
        "/console/authorizations",
        Some(&branch_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &branch_csrf),
            ("application_id", "app-branch"),
            ("person_id", &member_id.to_string()),
            ("action", "workspace.read"),
            ("effect", "allow"),
            ("condition_attribute", "id"),
            ("condition_op", "eq"),
            ("condition_value", "ws-branch"),
            ("reason", "本机构授权"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("/console/approvals"));

    let (status, _, _, _) = post_form(
        &app,
        "/console/authorizations",
        Some(&branch_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &branch_csrf),
            ("application_id", "app-branch"),
            ("person_id", &outsider_id.to_string()),
            ("action", "workspace.read"),
            ("effect", "allow"),
            ("condition_attribute", "id"),
            ("condition_op", "eq"),
            ("condition_value", "ws-south"),
            ("reason", "越范围人员"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _, _) = post_form(
        &app,
        "/console/authorizations",
        Some(&branch_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &branch_csrf),
            ("application_id", "app-branch"),
            ("person_id", &member_id.to_string()),
            ("action", "workspace.read"),
            ("effect", "allow"),
            ("condition_attribute", "organization_id"),
            ("condition_op", "eq"),
            ("condition_value", &south_id.to_string()),
            ("reason", "越范围组织条件"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Core level is group-only; standard level lets the branch apply directly
    let (_, _, auth_html) = get(&app, "/console/authorizations", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&auth_html);
    for (effect, level) in [("allow", "core"), ("deny", "standard")] {
        let (status, _, _, _) = post_form(
            &app,
            "/console/levels",
            Some(&sys_cookie),
            Some(ORIGIN),
            &[
                ("csrf", &sys_csrf),
                ("application_id", "app-branch"),
                ("action", "workspace.read"),
                ("effect", effect),
                ("level", level),
                ("reason", "分级配置"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let level_op: Uuid = sqlx::query_scalar(
            "SELECT operation_id FROM authorization_level_change WHERE status = 'pending'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let (status, _, _, _) = post_form(
            &app,
            &format!("/console/levels/{level_op}/approve"),
            Some(&sec_cookie),
            Some(ORIGIN),
            &[("csrf", &sec_csrf), ("decision_reason", "同意")],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }

    let (status, _, _, _) = post_form(
        &app,
        "/console/authorizations",
        Some(&branch_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &branch_csrf),
            ("application_id", "app-branch"),
            ("person_id", &member_id.to_string()),
            ("action", "workspace.read"),
            ("effect", "allow"),
            ("condition_attribute", "id"),
            ("condition_op", "eq"),
            ("condition_value", "ws-core"),
            ("reason", "核心授权"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, location, _, _) = post_form(
        &app,
        "/console/authorizations",
        Some(&branch_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &branch_csrf),
            ("application_id", "app-branch"),
            ("person_id", &member_id.to_string()),
            ("action", "workspace.read"),
            ("effect", "deny"),
            ("condition_attribute", "id"),
            ("condition_op", "eq"),
            ("condition_value", "ws-deny"),
            ("reason", "普通授权"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=applied_directly"));
    let own_rule: Uuid = sqlx::query_scalar(
        "SELECT id FROM action_grant WHERE application_id = 'app-branch'
         AND scope->'all'->0->>'attribute' = 'id' AND scope->'all'->0->>'value' = 'ws-deny'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    // A branch may only revoke grants it issued itself
    let group_rule: Uuid = sqlx::query_scalar(
        "SELECT id FROM action_grant WHERE application_id = 'app-branch'
         AND scope->'all'->0->>'attribute' = 'id' AND scope->'all'->0->>'value' = 'ws-core'",
    )
    .fetch_one(&pool)
    .await
    .unwrap_or(Uuid::nil());
    if !group_rule.is_nil() {
        let (status, _, _, _) = post_form(
            &app,
            &format!("/console/authorizations/{group_rule}/revoke"),
            Some(&branch_cookie),
            Some(ORIGIN),
            &[("csrf", &branch_csrf)],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/authorizations/{own_rule}/revoke"),
        Some(&branch_cookie),
        Some(ORIGIN),
        &[("csrf", &branch_csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // A scoped security admin cannot review; review stays with the group
    let (status, _, _, _) = post_form(
        &app,
        "/console/appointments/scoped",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("role", "security_admin"),
            ("organization_id", &east_id.to_string()),
            ("person_id", &branch_security_id.to_string()),
            ("password", "branch-sec-1234"),
            ("reason", "华东分公司安全管理员"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let scoped_sec_op: Uuid = sqlx::query_scalar(
        "SELECT operation_id FROM appointment_change WHERE kind = 'org_appoint' AND status = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/appointments/{scoped_sec_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (branch_sec_cookie, _) = login_scoped(
        &app,
        "branch-security",
        "branch-sec-1234",
        "security_admin",
        &east_id.to_string(),
    )
    .await;
    let pending_grant: Uuid = sqlx::query_scalar(
        "SELECT operation_id FROM governance_approval WHERE status = 'pending' LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (_, _, branch_sec_html) = get(&app, "/console/approvals", Some(&branch_sec_cookie)).await;
    let branch_sec_csrf = extract_csrf(&branch_sec_html);
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/approvals/{pending_grant}/approve"),
        Some(&branch_sec_cookie),
        Some(ORIGIN),
        &[("csrf", &branch_sec_csrf), ("decision_reason", "越权复核")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Revoking the scoped appointment ends the branch session immediately
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/appointments/{branch_appointment}/revoke-request"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let revoke_op: Uuid = sqlx::query_scalar(
        "SELECT operation_id FROM appointment_change WHERE kind = 'org_revoke' AND status = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/appointments/{revoke_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "撤销机构任命")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let remaining: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM appointment WHERE id = $1)")
            .bind(branch_appointment)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!remaining);
    let (status, location, _) = get(&app, "/console/people", Some(&branch_cookie)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location.as_deref(), Some("/console/login"));
}

async fn menu_get(
    app: &Router,
    app_id: &str,
    credential: &str,
    signed: &str,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/apps/{app_id}/menu"))
                .header(header::AUTHORIZATION, format!("Bearer {credential}"))
                .header("x-triad-identity", signed)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn menu_publication_requires_review_and_serves_personal_tree(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "菜单集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&people_html);
    for name in ["华东分公司", "华南分公司"] {
        let (status, _, _, _) = post_form(
            &app,
            "/console/organizations",
            Some(&sys_cookie),
            Some(ORIGIN),
            &[("csrf", &sys_csrf), ("name", name), ("parent_id", "")],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }
    let east_id: Uuid = sqlx::query_scalar("SELECT id FROM organization WHERE name = '华东分公司'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let south_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organization WHERE name = '华南分公司'")
            .fetch_one(&pool)
            .await
            .unwrap();
    for (username, organization) in [("member", &east_id), ("outsider", &south_id)] {
        let (status, _, _, _) = post_form(
            &app,
            "/console/people",
            Some(&sys_cookie),
            Some(ORIGIN),
            &[
                ("csrf", &sys_csrf),
                ("username", username),
                ("organization", &organization.to_string()),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }
    let member_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'member'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let outsider_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'outsider'")
        .fetch_one(&pool)
        .await
        .unwrap();

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let registered = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-menu", "issuer": "app-menu-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let credential = registered["result"]["credential"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut manifest = workspace_manifest(Some(full_pushdown()));
    manifest["menu_targets"] = json!([
        {"page": "/workspaces"},
        {"page": "/reports"},
        {"page": "/late"}
    ]);
    install_manifest(&pool, "app-menu", &manifest).await;
    for (subject, person_id) in [("member-sub", member_id), ("outsider-sub", outsider_id)] {
        store::apply_command(
            &pool,
            serde_json::from_value(json!({
                "command": "bind_identity", "application_id": "app-menu",
                "subject": subject, "person_id": person_id
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    }

    let (_, _, menus_html) = get(
        &app,
        "/console/menus?application_id=app-menu",
        Some(&sys_cookie),
    )
    .await;
    let sys_csrf = extract_csrf(&menus_html);
    let save = |id: &'static str,
                parent: &'static str,
                label: &'static str,
                position: &'static str,
                page: &'static str,
                visible_to: &'static str,
                organization: String| {
        let app = app.clone();
        let cookie = sys_cookie.clone();
        let csrf = sys_csrf.clone();
        async move {
            post_form(
                &app,
                "/console/menus/items",
                Some(&cookie),
                Some(ORIGIN),
                &[
                    ("csrf", &csrf),
                    ("application_id", "app-menu"),
                    ("id", id),
                    ("parent_id", parent),
                    ("label", label),
                    ("position", position),
                    ("page", page),
                    ("visible_to", visible_to),
                    ("organization_id", organization.as_str()),
                ],
            )
            .await
        }
    };
    let (status, _, _, _) = save(
        "workspaces",
        "",
        "工作区",
        "0",
        "/workspaces",
        "all",
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, _, _, _) = save(
        "east-reports",
        "workspaces",
        "华东报表",
        "1",
        "/reports",
        "organization",
        east_id.to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // Publishing requires review, and the draft is frozen while a request is pending
    let (status, location, _, _) = post_form(
        &app,
        "/console/menus/publish",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-menu"),
            ("reason", "首次发布"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=submitted"));
    let (status, _, _, _) = save(
        "late-item",
        "",
        "迟到项",
        "2",
        "/late",
        "all",
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, sec_html) = get(
        &app,
        "/console/menus?application_id=app-menu",
        Some(&sec_cookie),
    )
    .await;
    let sec_csrf = extract_csrf(&sec_html);
    let publish_op: Uuid =
        sqlx::query_scalar("SELECT operation_id FROM menu_change WHERE status = 'pending'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/menus/{publish_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意发布")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=applied"));
    let menu_version: i64 = sqlx::query_scalar(
        "SELECT version FROM menu_publication WHERE application_id = 'app-menu'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(menu_version, 1);

    // Applications read the published tree filtered for the person
    let (status, member_menu) = menu_get(
        &app,
        "app-menu",
        &credential,
        &assertion(&keypair, "app-menu-iss", "app-menu", "member-sub"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(member_menu["menu_version"], 1);
    assert_eq!(member_menu["menu"][0]["id"], "workspaces");
    assert_eq!(member_menu["menu"][0]["children"][0]["id"], "east-reports");

    let (status, outsider_menu) = menu_get(
        &app,
        "app-menu",
        &credential,
        &assertion(&keypair, "app-menu-iss", "app-menu", "outsider-sub"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outsider_menu["menu"][0]["id"], "workspaces");
    assert!(
        outsider_menu["menu"][0]["children"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let menu_audits: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_event WHERE event_type = 'decision.menu'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(menu_audits, 2);

    // A second publication bumps the version, and an unchanged draft cannot be published
    let (status, _, _, _) = save(
        "workspaces",
        "",
        "工作区首页",
        "0",
        "/workspaces",
        "all",
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, _, _, _) = post_form(
        &app,
        "/console/menus/publish",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-menu"),
            ("reason", "改名"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let second_op: Uuid =
        sqlx::query_scalar("SELECT operation_id FROM menu_change WHERE status = 'pending'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/menus/{second_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let menu_version: i64 = sqlx::query_scalar(
        "SELECT version FROM menu_publication WHERE application_id = 'app-menu'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(menu_version, 2);

    let (status, _, _, _) = post_form(
        &app,
        "/console/menus/publish",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-menu"),
            ("reason", "无变化"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn published_policy_rules_apply_by_subject_scope(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "策略集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&people_html);
    for name in ["华东分公司", "华南分公司"] {
        let (status, _, _, _) = post_form(
            &app,
            "/console/organizations",
            Some(&sys_cookie),
            Some(ORIGIN),
            &[("csrf", &sys_csrf), ("name", name), ("parent_id", "")],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }
    let east_id: Uuid = sqlx::query_scalar("SELECT id FROM organization WHERE name = '华东分公司'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let south_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organization WHERE name = '华南分公司'")
            .fetch_one(&pool)
            .await
            .unwrap();
    for (username, organization) in [("member", &east_id), ("outsider", &south_id)] {
        let (status, _, _, _) = post_form(
            &app,
            "/console/people",
            Some(&sys_cookie),
            Some(ORIGIN),
            &[
                ("csrf", &sys_csrf),
                ("username", username),
                ("organization", &organization.to_string()),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }
    let member_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'member'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let outsider_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'outsider'")
        .fetch_one(&pool)
        .await
        .unwrap();

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let registered = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-policy", "issuer": "app-policy-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let credential = registered["result"]["credential"]
        .as_str()
        .unwrap()
        .to_owned();
    install_workspace_manifest(&pool, "app-policy").await;
    for (subject, person_id) in [("member-sub", member_id), ("outsider-sub", outsider_id)] {
        store::apply_command(
            &pool,
            serde_json::from_value(json!({
                "command": "bind_identity", "application_id": "app-policy",
                "subject": subject, "person_id": person_id
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    }
    let member_assertion = assertion(&keypair, "app-policy-iss", "app-policy", "member-sub");
    let outsider_assertion = assertion(&keypair, "app-policy-iss", "app-policy", "outsider-sub");

    // Without published policy the person has no allow condition at all
    let (status, before) = decision_post(
        &app,
        "check",
        &credential,
        &member_assertion,
        facts("B", true),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(before["allowed"], false);
    assert_eq!(before["reason"], "no_matching_allow");
    assert_eq!(before["policy_release"], 0);

    let (_, _, policies_html) = get(
        &app,
        "/console/policies?application_id=app-policy",
        Some(&sys_cookie),
    )
    .await;
    let sys_csrf = extract_csrf(&policies_html);
    let save = |id: &'static str,
                effect: &'static str,
                attribute: &'static str,
                op: &'static str,
                value: &'static str,
                subject_kind: &'static str,
                organization: String| {
        let app = app.clone();
        let cookie = sys_cookie.clone();
        let csrf = sys_csrf.clone();
        async move {
            post_form(
                &app,
                "/console/policies/rules",
                Some(&cookie),
                Some(ORIGIN),
                &[
                    ("csrf", &csrf),
                    ("application_id", "app-policy"),
                    ("id", id),
                    ("action", "workspace.read"),
                    ("effect", effect),
                    ("condition_attribute", attribute),
                    ("condition_op", op),
                    ("condition_value", value),
                    ("subject_kind", subject_kind),
                    ("organization_id", organization.as_str()),
                ],
            )
            .await
        }
    };
    let (status, _, _, _) = save(
        "member-read",
        "allow",
        "active_member",
        "eq",
        "true",
        "all",
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, _, _, _) = post_form(
        &app,
        "/console/policies/publish",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-policy"),
            ("reason", "允许有效成员"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, sec_html) = get(
        &app,
        "/console/policies?application_id=app-policy",
        Some(&sec_cookie),
    )
    .await;
    let sec_csrf = extract_csrf(&sec_html);
    let publish_op: Uuid =
        sqlx::query_scalar("SELECT operation_id FROM policy_change WHERE status = 'pending'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/policies/{publish_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意发布")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // Policy rule B: effective members may read; a non-member still has no allow
    let (status, allowed) = decision_post(
        &app,
        "check",
        &credential,
        &member_assertion,
        facts("B", true),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(allowed["allowed"], true);
    assert_eq!(allowed["policy_release"], 1);
    let (_, non_member) = decision_post(
        &app,
        "check",
        &credential,
        &member_assertion,
        facts("B", false),
    )
    .await;
    assert_eq!(non_member["allowed"], false);
    assert_eq!(non_member["reason"], "no_matching_allow");

    // Second release adds an explicit deny for C and an organization-scoped allow
    let (status, _, _, _) = save("block-c", "deny", "id", "eq", "C", "all", String::new()).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, _, _, _) = save(
        "east-only",
        "allow",
        "id",
        "eq",
        "east-only",
        "organization",
        east_id.to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, _, _, _) = post_form(
        &app,
        "/console/policies/publish",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-policy"),
            ("reason", "补充规则"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let second_op: Uuid =
        sqlx::query_scalar("SELECT operation_id FROM policy_change WHERE status = 'pending'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/policies/{second_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // C: effective member but explicitly denied; deny wins over the policy allow
    let (_, denied) = decision_post(
        &app,
        "check",
        &credential,
        &member_assertion,
        facts("C", true),
    )
    .await;
    assert_eq!(denied["allowed"], false);
    assert_eq!(denied["reason"], "explicit_deny");
    assert_eq!(denied["policy_release"], 2);

    // Organization-scoped allow reaches the branch member only
    let (_, east_member) = decision_post(
        &app,
        "check",
        &credential,
        &member_assertion,
        facts("east-only", false),
    )
    .await;
    assert_eq!(east_member["allowed"], true);
    let (_, south_person) = decision_post(
        &app,
        "check",
        &credential,
        &outsider_assertion,
        facts("east-only", false),
    )
    .await;
    assert_eq!(south_person["allowed"], false);
    assert_eq!(south_person["reason"], "no_matching_allow");

    let published_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_event WHERE event_type = 'policy.published'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(published_events, 2);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn published_capability_manifest_gates_actions_and_facts(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "能力清单集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let person = store::apply_command(
        &pool,
        serde_json::from_value(json!({"command": "create_person", "username": "reader"})).unwrap(),
    )
    .await
    .unwrap();
    let person_id = person["result"]["id"].as_str().unwrap().to_owned();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let registered = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-cap", "issuer": "app-cap-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let credential = registered["result"]["credential"]
        .as_str()
        .unwrap()
        .to_owned();
    store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "bind_identity", "application_id": "app-cap",
            "subject": "reader-sub", "person_id": person_id
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let signed = assertion(&keypair, "app-cap-iss", "app-cap", "reader-sub");

    // Without a published manifest there is no implicit built-in capability
    let (status, unpublished) =
        decision_post(&app, "check", &credential, &signed, facts("A", false)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(unpublished["code"], "capability_not_published");
    let (status, unknown) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        json!({"action": "task.read", "resource": {"id": "t-1"}}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(unknown["code"], "capability_not_published");

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, page_html) = get(
        &app,
        "/console/capabilities?application_id=app-cap",
        Some(&sys_cookie),
    )
    .await;
    let sys_csrf = extract_csrf(&page_html);
    let manifest = json!({
        "actions": [
            {"id": "workspace.read", "resource_type": "workspace"},
            {"id": "task.read", "resource_type": "task"}
        ],
        "resource_types": [
            {"id": "workspace", "attributes": [
                {"name": "id", "type": "string", "source": "state"},
                {"name": "organization_id", "type": "uuid", "source": "state", "nullable": true},
                {"name": "owner_subject", "type": "string", "source": "state"},
                {"name": "active_member", "type": "boolean", "source": "state"},
                {"name": "active", "type": "boolean", "source": "state"}
            ]},
            {"id": "task", "attributes": [
                {"name": "id", "type": "string", "source": "state"},
                {"name": "assignee_subject", "type": "string", "source": "state"}
            ]}
        ],
        "menu_targets": [{"page": "/workspaces"}]
    });
    let publish = |manifest: String| {
        let app = app.clone();
        let cookie = sys_cookie.clone();
        let csrf = sys_csrf.clone();
        async move {
            post_form(
                &app,
                "/console/capabilities/publish",
                Some(&cookie),
                Some(ORIGIN),
                &[
                    ("csrf", &csrf),
                    ("application_id", "app-cap"),
                    ("manifest", &manifest),
                    ("reason", "登记任务读取"),
                ],
            )
            .await
        }
    };

    // Structural problems and capability mismatches are refused, and the
    // error response keeps the editor and submitted manifest for correction.
    let (status, _, _, body) = publish(
        json!({"actions": [{"id": "task.read", "resource_type": "missing"}], "resource_types": []})
            .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("发布未完成"));
    assert!(body.contains("能力清单校验未通过"));
    assert!(body.contains("data-cap-editor"));
    assert!(body.contains("task.read"));
    let mut legacy = manifest.clone();
    legacy["query_capability"] = json!(2);
    let (status, _, _, body) = publish(legacy.to_string()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("发布未完成"));
    assert!(body.contains("query_capability"));
    let (_, _, _, json_mode_error) = post_form(
        &app,
        "/console/capabilities/publish",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-cap"),
            ("manifest", "{\"actions\": []}"),
            ("reason", "json 模式校验失败"),
            ("editor_mode", "json"),
        ],
    )
    .await;
    assert!(json_mode_error.contains("data-cap-initial-mode=\"json\""));
    assert!(json_mode_error.contains("发布未完成"));

    let (status, location, _, _) = publish(manifest.to_string()).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=published"));
    let version: i64 = sqlx::query_scalar(
        "SELECT max(version) FROM application_capability WHERE application_id = 'app-cap'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(version, 1);

    // Declared facts must match the registered resource type
    let (status, decision) =
        decision_post(&app, "check", &credential, &signed, facts("A", false)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(decision["reason"], "no_matching_allow");
    let (status, missing) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        json!({"action": "workspace.read", "resource": {"id": "A", "owner_subject": "owner", "active_member": false}}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(missing["code"], "invalid_resource_facts");
    let (status, extra) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        json!({"action": "workspace.read", "resource": {
            "id": "A", "organization_id": null, "owner_subject": "owner",
            "active_member": false, "active": true, "unexpected": 1
        }}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(extra["code"], "invalid_resource_facts");

    // A declared action without any grant or policy rule is denied
    let task_facts =
        json!({"action": "task.read", "resource": {"id": "t-1", "assignee_subject": "reader-sub"}});
    let (status, no_rule) =
        decision_post(&app, "check", &credential, &signed, task_facts.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(no_rule["allowed"], false);
    assert_eq!(no_rule["reason"], "no_matching_allow");

    // The action is authorized by configuration alone
    let (_, _, auth_html) = get(&app, "/console/authorizations", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&auth_html);
    let (status, location, _, _) = post_form(
        &app,
        "/console/authorizations",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-cap"),
            ("action", "task.read"),
            ("person_id", &person_id.to_string()),
            ("effect", "allow"),
            (
                "condition",
                &json!({"all": [{"op": "eq_subject", "attribute": "assignee_subject"}]})
                    .to_string(),
            ),
            ("reason", "任务读取授权"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("/console/approvals"));
    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, sec_html) = get(&app, "/console/approvals", Some(&sec_cookie)).await;
    let sec_csrf = extract_csrf(&sec_html);
    let grant_op: Uuid =
        sqlx::query_scalar("SELECT operation_id FROM governance_approval WHERE status = 'pending'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/approvals/{grant_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, granted) = decision_post(&app, "check", &credential, &signed, task_facts).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(granted["allowed"], true);
    let (status, other_task) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        json!({"action": "task.read", "resource": {"id": "t-2", "assignee_subject": "someone-else"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(other_task["allowed"], false);

    let (_, _, after_html) = get(
        &app,
        "/console/capabilities?application_id=app-cap",
        Some(&sys_cookie),
    )
    .await;
    assert!(after_html.contains("task.read"));
    let (_, _, security_html) = get(
        &app,
        "/console/capabilities?application_id=app-cap",
        Some(&sec_cookie),
    )
    .await;
    assert!(security_html.contains("data-cap-editable=\"0\""));
    assert!(security_html.contains("cap-manifest"));
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn generic_conditions_use_declared_attributes(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "通用条件集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let person = store::apply_command(
        &pool,
        serde_json::from_value(json!({"command": "create_person", "username": "reader"})).unwrap(),
    )
    .await
    .unwrap();
    let person_id = person["result"]["id"].as_str().unwrap().to_owned();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let registered = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-generic", "issuer": "app-generic-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let credential = registered["result"]["credential"]
        .as_str()
        .unwrap()
        .to_owned();
    store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "bind_identity", "application_id": "app-generic",
            "subject": "reader-sub", "person_id": person_id
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let signed = assertion(&keypair, "app-generic-iss", "app-generic", "reader-sub");

    // The application declares extra attributes on top of the workspace facts
    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, page_html) = get(
        &app,
        "/console/capabilities?application_id=app-generic",
        Some(&sys_cookie),
    )
    .await;
    let sys_csrf = extract_csrf(&page_html);
    let manifest = json!({
        "actions": [{"id": "workspace.read", "resource_type": "workspace"}],
        "resource_types": [{"id": "workspace", "attributes": [
            {"name": "id", "type": "string", "source": "state"},
            {"name": "organization_id", "type": "uuid", "source": "state", "nullable": true},
            {"name": "owner_subject", "type": "string", "source": "state"},
            {"name": "active_member", "type": "boolean", "source": "state"},
            {"name": "active", "type": "boolean", "source": "state"},
            {"name": "classification", "type": "string", "source": "state"},
            {"name": "assignee_subject", "type": "string", "source": "state"}
        ]}]
    });
    let (status, _, _, _) = post_form(
        &app,
        "/console/capabilities/publish",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-generic"),
            ("manifest", &manifest.to_string()),
            ("reason", "登记扩展属性"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (_, _, auth_html) = get(&app, "/console/authorizations", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&auth_html);
    let grant = |condition: String| {
        let app = app.clone();
        let cookie = sys_cookie.clone();
        let csrf = sys_csrf.clone();
        let person = person_id.clone();
        async move {
            post_form(
                &app,
                "/console/authorizations",
                Some(&cookie),
                Some(ORIGIN),
                &[
                    ("csrf", &csrf),
                    ("application_id", "app-generic"),
                    ("person_id", &person),
                    ("action", "workspace.read"),
                    ("effect", "allow"),
                    ("condition", &condition),
                    ("reason", "通用条件"),
                ],
            )
            .await
        }
    };

    // A condition over an undeclared attribute is refused
    let (status, _, _, _) =
        grant(json!({"all": [{"op": "eq", "attribute": "unknown", "value": "x"}]}).to_string())
            .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Set membership over a declared attribute, plus a subject-bound predicate
    let (status, location, _, body) = grant(
        json!({"all": [
            {"op": "in", "attribute": "classification", "values": ["internal", "public"]},
            {"op": "eq_subject", "attribute": "assignee_subject"}
        ]})
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert!(location.unwrap().contains("/console/approvals"));

    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, sec_html) = get(&app, "/console/approvals", Some(&sec_cookie)).await;
    let sec_csrf = extract_csrf(&sec_html);
    let op_id: Uuid =
        sqlx::query_scalar("SELECT operation_id FROM governance_approval WHERE status = 'pending'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/approvals/{op_id}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let resource = |classification: &str, assignee: &str| {
        json!({"action": "workspace.read", "resource": {
            "id": "A", "organization_id": null, "owner_subject": "owner",
            "active_member": false, "active": true,
            "classification": classification, "assignee_subject": assignee
        }})
    };
    let (_, allowed) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        resource("internal", "reader-sub"),
    )
    .await;
    assert_eq!(allowed["allowed"], true);
    let (_, wrong_class) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        resource("secret", "reader-sub"),
    )
    .await;
    assert_eq!(wrong_class["allowed"], false);
    assert_eq!(wrong_class["reason"], "no_matching_allow");
    let (_, wrong_subject) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        resource("internal", "someone-else"),
    )
    .await;
    assert_eq!(wrong_subject["allowed"], false);

    // Facts that omit a declared attribute are refused
    let (status, missing) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        json!({"action": "workspace.read", "resource": {
            "id": "A", "organization_id": null, "owner_subject": "owner",
            "active_member": false, "active": true, "classification": "internal"
        }}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(missing["code"], "invalid_resource_facts");
}

async fn operation_request(
    app: &Router,
    method: &str,
    path: &str,
    credential: &str,
    signed: &str,
    body: Value,
) -> (StatusCode, Value) {
    let request = if method == "get" {
        Request::get(path)
    } else {
        Request::post(path).header(header::CONTENT_TYPE, "application/json")
    };
    let response = app
        .clone()
        .oneshot(
            request
                .header(header::AUTHORIZATION, format!("Bearer {credential}"))
                .header("x-triad-identity", signed)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn managed_operations_run_claim_and_receipt_protocol(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "受管操作集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let person = store::apply_command(
        &pool,
        serde_json::from_value(json!({"command": "create_person", "username": "operator"}))
            .unwrap(),
    )
    .await
    .unwrap();
    let person_id = person["result"]["id"].as_str().unwrap().to_owned();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let registered = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-ops", "issuer": "app-ops-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let credential = registered["result"]["credential"]
        .as_str()
        .unwrap()
        .to_owned();
    store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "bind_identity", "application_id": "app-ops",
            "subject": "operator-sub", "person_id": person_id
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let signed = assertion(&keypair, "app-ops-iss", "app-ops", "operator-sub");

    // The application declares the action it wants managed
    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, page_html) = get(
        &app,
        "/console/capabilities?application_id=app-ops",
        Some(&sys_cookie),
    )
    .await;
    let sys_csrf = extract_csrf(&page_html);
    let manifest = json!({
        "actions": [
            {"id": "workspace.read", "resource_type": "workspace"},
            {"id": "settings.update", "resource_type": "settings"}
        ],
        "resource_types": [
            {"id": "workspace", "attributes": [
                {"name": "id", "type": "string", "source": "state"},
                {"name": "organization_id", "type": "uuid", "source": "state", "nullable": true},
                {"name": "owner_subject", "type": "string", "source": "state"},
                {"name": "active_member", "type": "boolean", "source": "state"},
                {"name": "active", "type": "boolean", "source": "state"}
            ]},
            {"id": "settings", "attributes": [
                {"name": "key", "type": "string", "source": "state"}
            ]}
        ]
    });
    let (status, _, _, _) = post_form(
        &app,
        "/console/capabilities/publish",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-ops"),
            ("manifest", &manifest.to_string()),
            ("reason", "登记设置变更动作"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // An undeclared action cannot be submitted
    let (status, undeclared) = operation_request(
        &app,
        "post",
        "/v1/operations",
        &credential,
        &signed,
        json!({
            "action": "billing.write", "target": "invoice", "idempotency_key": "op-unknown"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(undeclared["code"], "unsupported_action");

    let request = json!({
        "action": "settings.update",
        "target": "system.settings",
        "summary": {"key": "theme", "value": "dark"},
        "expected_resource_version": "7",
        "idempotency_key": "op-1",
        "reason": "切换深色主题"
    });
    let (status, created) = operation_request(
        &app,
        "post",
        "/v1/operations",
        &credential,
        &signed,
        request.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["status"], "pending");
    let operation_id = created["operation_id"].as_str().unwrap().to_owned();

    // The same idempotency key returns the same operation; different parameters conflict
    let (status, repeated) = operation_request(
        &app,
        "post",
        "/v1/operations",
        &credential,
        &signed,
        request.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(repeated["operation_id"], created["operation_id"]);
    let mut conflicting = request.clone();
    conflicting["target"] = json!("other.settings");
    let (status, _) = operation_request(
        &app,
        "post",
        "/v1/operations",
        &credential,
        &signed,
        conflicting,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Claiming before approval is refused
    let (status, _) = operation_request(
        &app,
        "post",
        &format!("/v1/operations/{operation_id}/claim"),
        &credential,
        &signed,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // The group reviewer approves through the console
    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, ops_html) = get(&app, "/console/operations", Some(&sec_cookie)).await;
    let sec_csrf = extract_csrf(&ops_html);
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/operations/{operation_id}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意变更")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, claimed) = operation_request(
        &app,
        "post",
        &format!("/v1/operations/{operation_id}/claim"),
        &credential,
        &signed,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(claimed["status"], "executing");
    assert_eq!(claimed["expected_resource_version"], "7");

    let receipt = json!({
        "status": "applied",
        "result": {"key": "theme", "value": "dark"},
        "resource_version": "8"
    });
    let (status, applied) = operation_request(
        &app,
        "post",
        &format!("/v1/operations/{operation_id}/receipt"),
        &credential,
        &signed,
        receipt.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(applied["status"], "applied");
    assert_eq!(applied["receipt"]["resource_version"], "8");

    // Repeating the receipt is idempotent; a different result conflicts
    let (status, again) = operation_request(
        &app,
        "post",
        &format!("/v1/operations/{operation_id}/receipt"),
        &credential,
        &signed,
        receipt,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["receipt"], applied["receipt"]);
    let (status, _) = operation_request(
        &app,
        "post",
        &format!("/v1/operations/{operation_id}/receipt"),
        &credential,
        &signed,
        json!({"status": "failed", "error": "写入失败"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, queried) = operation_request(
        &app,
        "get",
        &format!("/v1/operations/{operation_id}"),
        &credential,
        &signed,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(queried["status"], "applied");

    // A different person bound to the same application must not read or
    // finalize the operation.
    let manager_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'manager'")
        .fetch_one(&pool)
        .await
        .unwrap();
    store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "bind_identity", "application_id": "app-ops",
            "subject": "other-sub", "person_id": manager_id
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let other_signed = assertion(&keypair, "app-ops-iss", "app-ops", "other-sub");
    let (status, _) = operation_request(
        &app,
        "get",
        &format!("/v1/operations/{operation_id}"),
        &credential,
        &other_signed,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = operation_request(
        &app,
        "post",
        &format!("/v1/operations/{operation_id}/receipt"),
        &credential,
        &other_signed,
        json!({"status": "applied", "result": {"key": "theme", "value": "dark"}, "resource_version": "8"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, third) = operation_request(
        &app,
        "post",
        "/v1/operations",
        &credential,
        &signed,
        json!({
            "action": "settings.update", "target": "system.settings",
            "summary": {"key": "language", "value": "zh-CN"}, "idempotency_key": "op-3"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let third_id = third["operation_id"].as_str().unwrap().to_owned();
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/operations/{third_id}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意变更")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, _) = operation_request(
        &app,
        "post",
        &format!("/v1/operations/{third_id}/claim"),
        &credential,
        &signed,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = operation_request(
        &app,
        "post",
        &format!("/v1/operations/{third_id}/claim"),
        &credential,
        &other_signed,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The requester can withdraw a pending operation
    let (status, second) = operation_request(
        &app,
        "post",
        "/v1/operations",
        &credential,
        &signed,
        json!({
            "action": "settings.update", "target": "system.settings",
            "summary": {"key": "locale", "value": "zh-CN"}, "idempotency_key": "op-2"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let second_id = second["operation_id"].as_str().unwrap().to_owned();
    let (status, withdrawn) = operation_request(
        &app,
        "post",
        &format!("/v1/operations/{second_id}/withdraw"),
        &credential,
        &signed,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(withdrawn["status"], "withdrawn");

    let events: Vec<String> = sqlx::query_scalar(
        "SELECT event_type FROM audit_event WHERE details->>'operation_id' = $1",
    )
    .bind(&operation_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    for expected in [
        "operation.submitted",
        "operation.approved",
        "operation.claimed",
        "operation.receipt",
    ] {
        assert!(events.iter().any(|event| event == expected), "{expected}");
    }
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn disabling_requester_cancels_inflight_operation(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "停用对账集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let person = store::apply_command(
        &pool,
        serde_json::from_value(json!({"command": "create_person", "username": "operator"}))
            .unwrap(),
    )
    .await
    .unwrap();
    let person_id = Uuid::parse_str(person["result"]["id"].as_str().unwrap()).unwrap();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let registered = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-cancel", "issuer": "app-cancel-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let credential = registered["result"]["credential"]
        .as_str()
        .unwrap()
        .to_owned();
    store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "bind_identity", "application_id": "app-cancel",
            "subject": "operator-sub", "person_id": person_id
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let signed = assertion(&keypair, "app-cancel-iss", "app-cancel", "operator-sub");

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, page_html) = get(
        &app,
        "/console/capabilities?application_id=app-cancel",
        Some(&sys_cookie),
    )
    .await;
    let sys_csrf = extract_csrf(&page_html);
    let manifest = json!({
        "actions": [{"id": "settings.update", "resource_type": "settings"}],
        "resource_types": [{"id": "settings", "attributes": [
            {"name": "key", "type": "string", "source": "state"}
        ]}]
    });
    let (status, _, _, _) = post_form(
        &app,
        "/console/capabilities/publish",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-cancel"),
            ("manifest", &manifest.to_string()),
            ("reason", "登记设置变更"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, created) = operation_request(
        &app,
        "post",
        "/v1/operations",
        &credential,
        &signed,
        json!({
            "action": "settings.update", "target": "system.settings",
            "summary": {"key": "theme"}, "idempotency_key": "cancel-1"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let operation_id = created["operation_id"].as_str().unwrap().to_owned();

    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, ops_html) = get(&app, "/console/operations", Some(&sec_cookie)).await;
    let sec_csrf = extract_csrf(&ops_html);
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/operations/{operation_id}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, claimed) = operation_request(
        &app,
        "post",
        &format!("/v1/operations/{operation_id}/claim"),
        &credential,
        &signed,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(claimed["status"], "executing");

    // Disabling the requester leaves the operation pending and asks for cancellation
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&people_html);
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/people/{person_id}/disable"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let pending: bool = sqlx::query_scalar("SELECT revocation_pending FROM person WHERE id = $1")
        .bind(person_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(pending);

    let (status, queried) = operation_request(
        &app,
        "get",
        &format!("/v1/operations/{operation_id}"),
        &credential,
        &signed,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(queried["cancel_requested"], true);

    // A repeated claim stays idempotent and carries the cancellation request
    let (status, reclaimed) = operation_request(
        &app,
        "post",
        &format!("/v1/operations/{operation_id}/claim"),
        &credential,
        &signed,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reclaimed["cancel_requested"], true);
    assert_eq!(reclaimed["cancel_reason"], "发起人已停用");

    // The application abandons its transaction and reports the outcome
    let (status, receipt) = operation_request(
        &app,
        "post",
        &format!("/v1/operations/{operation_id}/receipt"),
        &credential,
        &signed,
        json!({"status": "failed", "error": "已按取消请求放弃"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(receipt["status"], "failed");

    let pending: bool = sqlx::query_scalar("SELECT revocation_pending FROM person WHERE id = $1")
        .bind(person_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!pending);
    let completed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM audit_event
         WHERE event_type = 'person.disabled' AND target = $1)",
    )
    .bind(person_id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(completed);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn pushdown_hints_do_not_gate_saved_conditions(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "下推提示集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let person = store::apply_command(
        &pool,
        serde_json::from_value(json!({"command": "create_person", "username": "reader"})).unwrap(),
    )
    .await
    .unwrap();
    let person_id = person["result"]["id"].as_str().unwrap().to_owned();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let registered = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-filter", "issuer": "app-filter-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let credential = registered["result"]["credential"]
        .as_str()
        .unwrap()
        .to_owned();
    store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "bind_identity", "application_id": "app-filter",
            "subject": "reader-sub", "person_id": person_id
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let signed = assertion(&keypair, "app-filter-iss", "app-filter", "reader-sub");

    // Pushdown is a performance hint: the application can execute only id eq itself.
    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, page_html) = get(
        &app,
        "/console/capabilities?application_id=app-filter",
        Some(&sys_cookie),
    )
    .await;
    let sys_csrf = extract_csrf(&page_html);
    let mut manifest = workspace_manifest(Some(json!({"attributes": ["id"], "ops": ["eq"]})));
    manifest["actions"][0]["resource_type"] = json!("workspace");
    let (status, _, _, _) = post_form(
        &app,
        "/console/capabilities/publish",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-filter"),
            ("manifest", &manifest.to_string()),
            ("reason", "声明可选下推能力"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (_, _, auth_html) = get(&app, "/console/authorizations", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&auth_html);
    let grant = |condition: String| {
        let app = app.clone();
        let cookie = sys_cookie.clone();
        let csrf = sys_csrf.clone();
        let person_id = person_id.clone();
        async move {
            post_form(
                &app,
                "/console/authorizations",
                Some(&cookie),
                Some(ORIGIN),
                &[
                    ("csrf", &csrf),
                    ("application_id", "app-filter"),
                    ("action", "workspace.read"),
                    ("person_id", &person_id),
                    ("effect", "allow"),
                    ("condition", &condition),
                    ("reason", "下推提示测试"),
                ],
            )
            .await
        }
    };

    // Conditions outside the pushdown declaration are still saved and evaluated
    // through candidate facts (batch) instead of being rejected at save time.
    let (status, location, _, body) = grant(
        json!({"all": [{"op": "eq", "attribute": "active_member", "value": true}]}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert!(location.unwrap().contains("/console/approvals"));

    let (status, _, _, body) =
        grant(json!({"all": [{"op": "in", "attribute": "id", "values": ["A", "B"]}]}).to_string())
            .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");

    let (status, _, _, body) =
        grant(json!({"all": [{"op": "eq", "attribute": "id", "value": "A"}]}).to_string()).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");

    let sec_cookie = login(&app, "security", "security-pass-1234", "security_admin")
        .await
        .0;
    let pending: Vec<Uuid> = sqlx::query_scalar(
        "SELECT operation_id FROM governance_approval WHERE status = 'pending' ORDER BY created_at",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(pending.len(), 3);
    for op in pending {
        let (_, _, sec_html) = get(
            &app,
            &format!("/console/approvals?id={op}"),
            Some(&sec_cookie),
        )
        .await;
        let sec_csrf = extract_csrf(&sec_html);
        let (status, _, _, _) = post_form(
            &app,
            &format!("/console/approvals/{op}/approve"),
            Some(&sec_cookie),
            Some(ORIGIN),
            &[("csrf", &sec_csrf), ("decision_reason", "同意")],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }

    // active_member is not pushdown-able but still authorizes the read.
    let (status, decision) =
        decision_post(&app, "check", &credential, &signed, facts("A", true)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(decision["allowed"], true);

    // The filter response tells the application how to execute the conditions.
    let (status, filtered) = decision_post(
        &app,
        "filter",
        &credential,
        &signed,
        json!({"action": "workspace.read"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(filtered["execution"]["mode"], "candidate");

    let (_, _, capability_html) = get(
        &app,
        "/console/capabilities?application_id=app-filter",
        Some(&sys_cookie),
    )
    .await;
    assert!(capability_html.contains("下推能力"));
    assert!(capability_html.contains("id（eq）"));
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn application_menu_items_join_the_published_tree(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "菜单来源集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let person = store::apply_command(
        &pool,
        serde_json::from_value(json!({"command": "create_person", "username": "reader"})).unwrap(),
    )
    .await
    .unwrap();
    let person_id = person["result"]["id"].as_str().unwrap().to_owned();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let registered = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-menus", "issuer": "app-menus-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let credential = registered["result"]["credential"]
        .as_str()
        .unwrap()
        .to_owned();
    store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "bind_identity", "application_id": "app-menus",
            "subject": "reader-sub", "person_id": person_id
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let signed = assertion(&keypair, "app-menus-iss", "app-menus", "reader-sub");

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;

    // The group publishes one entry of its own
    let (_, _, menus_html) = get(
        &app,
        "/console/menus?application_id=app-menus",
        Some(&sys_cookie),
    )
    .await;
    let sys_csrf = extract_csrf(&menus_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/menus/items",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-menus"),
            ("id", "group-entry"),
            ("parent_id", ""),
            ("label", "集团入口"),
            ("position", "5"),
            ("page", "/group"),
            ("visible_to", "all"),
            ("organization_id", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, _, _, _) = post_form(
        &app,
        "/console/menus/publish",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-menus"),
            ("reason", "集团入口"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, sec_html) = get(
        &app,
        "/console/menus?application_id=app-menus",
        Some(&sec_cookie),
    )
    .await;
    let sec_csrf = extract_csrf(&sec_html);
    let publish_op: Uuid =
        sqlx::query_scalar("SELECT operation_id FROM menu_change WHERE status = 'pending'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/menus/{publish_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // The application registers its own entries in its capability manifest
    let (_, _, capability_html) = get(
        &app,
        "/console/capabilities?application_id=app-menus",
        Some(&sys_cookie),
    )
    .await;
    let sys_csrf = extract_csrf(&capability_html);
    let manifest = json!({
        "actions": [{"id": "workspace.read", "resource_type": "workspace"}],
        "resource_types": [{"id": "workspace", "attributes": [
            {"name": "id", "type": "string", "source": "state"}
        ]}],
        "menu_targets": [{"page": "/workspaces"}, {"page": "/reports"}],
        "menu_items": [
            {"id": "workspaces", "label": "工作区", "page": "/workspaces", "position": 0},
            {"id": "reports", "parent_id": "workspaces", "label": "报表", "page": "/reports", "position": 1}
        ]
    });
    let (status, _, _, _) = post_form(
        &app,
        "/console/capabilities/publish",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-menus"),
            ("manifest", &manifest.to_string()),
            ("reason", "登记菜单"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // Both kinds of entries arrive in one tree
    let (status, menu) = menu_get(&app, "app-menus", &credential, &signed).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(menu["capability_version"], 1);
    let entries = menu["menu"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["id"], "workspaces");
    assert_eq!(entries[0]["children"][0]["id"], "reports");
    assert_eq!(entries[1]["id"], "group-entry");

    // A group entry may not take an identifier the application registered
    let (status, _, _, body) = post_form(
        &app,
        "/console/menus/items",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-menus"),
            ("id", "workspaces"),
            ("parent_id", ""),
            ("label", "冲突项"),
            ("position", "9"),
            ("page", "/group"),
            ("visible_to", "all"),
            ("organization_id", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn audit_granularity_controls_decision_records(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "审计粒度集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let person = store::apply_command(
        &pool,
        serde_json::from_value(json!({"command": "create_person", "username": "reader"})).unwrap(),
    )
    .await
    .unwrap();
    let person_id = person["result"]["id"].as_str().unwrap().to_owned();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let registered = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-audit", "issuer": "app-audit-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let credential = registered["result"]["credential"]
        .as_str()
        .unwrap()
        .to_owned();
    store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "bind_identity", "application_id": "app-audit",
            "subject": "reader-sub", "person_id": person_id
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    install_workspace_manifest(&pool, "app-audit").await;
    store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "create_grant", "action": "workspace.read",
            "application_id": "app-audit", "person_id": person_id,
            "effect": "allow", "scope": {"all": [{"op": "eq", "attribute": "id", "value": "A"}]}
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let signed = assertion(&keypair, "app-audit-iss", "app-audit", "reader-sub");
    let decisions = |pool: PgPool| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_event WHERE event_type = 'decision.checked'",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };

    // Default granularity records every decision
    let (status, allowed) =
        decision_post(&app, "check", &credential, &signed, facts("A", false)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(allowed["allowed"], true);
    let (_, denied) = decision_post(&app, "check", &credential, &signed, facts("B", false)).await;
    assert_eq!(denied["allowed"], false);
    assert_eq!(decisions(pool.clone()).await, 2);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, policy_html) = get(&app, "/console/audit-policy", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&policy_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/audit-policy",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-audit"),
            ("action", "workspace.read"),
            ("granularity", "denials"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // Only denials are recorded
    let (_, allowed) = decision_post(&app, "check", &credential, &signed, facts("A", false)).await;
    assert_eq!(allowed["allowed"], true);
    let (_, denied) = decision_post(&app, "check", &credential, &signed, facts("B", false)).await;
    assert_eq!(denied["allowed"], false);
    assert_eq!(decisions(pool.clone()).await, 3);

    let (status, _, _, _) = post_form(
        &app,
        "/console/audit-policy",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-audit"),
            ("action", "workspace.read"),
            ("granularity", "summary"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // Summary keeps hourly counters instead of events
    let (_, _) = decision_post(&app, "check", &credential, &signed, facts("A", false)).await;
    let (_, _) = decision_post(&app, "check", &credential, &signed, facts("B", false)).await;
    assert_eq!(decisions(pool.clone()).await, 3);
    let counts: Vec<(String, i64)> = sqlx::query_as(
        "SELECT outcome, count FROM audit_summary WHERE application_id = 'app-audit' ORDER BY outcome",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        counts,
        vec![
            ("allowed".to_owned(), 1),
            ("no_matching_allow".to_owned(), 1)
        ]
    );
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn role_grants_reach_group_members_within_scope(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "角色群组集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&people_html);
    for username in ["member", "outsider"] {
        let (status, _, _, _) = post_form(
            &app,
            "/console/people",
            Some(&sys_cookie),
            Some(ORIGIN),
            &[
                ("csrf", &sys_csrf),
                ("username", username),
                ("organization", ""),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }
    let member_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'member'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let outsider_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'outsider'")
        .fetch_one(&pool)
        .await
        .unwrap();

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let registered = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-roles", "issuer": "app-roles-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let credential = registered["result"]["credential"]
        .as_str()
        .unwrap()
        .to_owned();
    install_workspace_manifest(&pool, "app-roles").await;
    for (subject, person_id) in [("member-sub", member_id), ("outsider-sub", outsider_id)] {
        store::apply_command(
            &pool,
            serde_json::from_value(json!({
                "command": "bind_identity", "application_id": "app-roles",
                "subject": subject, "person_id": person_id.to_string()
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    }
    let member_assertion = assertion(&keypair, "app-roles-iss", "app-roles", "member-sub");
    let outsider_assertion = assertion(&keypair, "app-roles-iss", "app-roles", "outsider-sub");

    // Group, role and rule are configured through the console
    let (_, _, roles_html) = get(&app, "/console/roles", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&roles_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/roles/groups",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf), ("name", "分析组")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let group_id: Uuid = sqlx::query_scalar("SELECT id FROM member_group WHERE name = '分析组'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        "/console/roles/members",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("group_id", &group_id.to_string()),
            ("username", "member"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, _, _, _) = post_form(
        &app,
        "/console/roles/business",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-roles"),
            ("id", "analyst"),
            ("name", "分析师"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, _, _, _) = post_form(
        &app,
        "/console/roles/rules",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-roles"),
            ("role_id", "analyst"),
            ("action", "workspace.read"),
            ("effect", "allow"),
            (
                "condition",
                &json!({"all": [{"op": "eq", "attribute": "id", "value": "A"}]}).to_string(),
            ),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // Before the grant neither person can read
    let (_, before) = decision_post(
        &app,
        "check",
        &credential,
        &member_assertion,
        facts("A", false),
    )
    .await;
    assert_eq!(before["allowed"], false);

    // Granting to the group needs review
    let (status, _, _, _) = post_form(
        &app,
        "/console/roles/grants",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-roles"),
            ("role_id", "analyst"),
            ("subject_kind", "group"),
            ("person_id", ""),
            ("group_id", &group_id.to_string()),
            ("organization_id", ""),
            ("expires_on", ""),
            ("reason", "分析组只读"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, sec_html) = get(&app, "/console/roles", Some(&sec_cookie)).await;
    let sec_csrf = extract_csrf(&sec_html);
    let grant_op: Uuid =
        sqlx::query_scalar("SELECT operation_id FROM role_grant_change WHERE status = 'pending'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/roles/grants/{grant_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // The group member is authorized, a non-member is not
    let (_, member_decision) = decision_post(
        &app,
        "check",
        &credential,
        &member_assertion,
        facts("A", false),
    )
    .await;
    assert_eq!(member_decision["allowed"], true);
    let (_, outsider_decision) = decision_post(
        &app,
        "check",
        &credential,
        &outsider_assertion,
        facts("A", false),
    )
    .await;
    assert_eq!(outsider_decision["allowed"], false);

    // Revoking the grant closes access immediately
    let grant_id: Uuid = sqlx::query_scalar("SELECT id FROM role_grant LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (status, _, _, body) = post_form(
        &app,
        &format!("/console/roles/grants/{grant_id}/revoke"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let (_, after) = decision_post(
        &app,
        "check",
        &credential,
        &member_assertion,
        facts("A", false),
    )
    .await;
    assert_eq!(after["allowed"], false);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn totp_enrollment_guards_console_login(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "多因素集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, mfa_html) = get(&app, "/console/mfa", Some(&sys_cookie)).await;
    let csrf = extract_csrf(&mfa_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/mfa/begin",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let secret: Vec<u8> = sqlx::query_scalar(
        "SELECT totp_secret FROM console_account c JOIN person p ON p.id = c.person_id
         WHERE p.username = 'manager'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let code = triad_governance::totp::current_code(&secret, now);
    let (status, _, _, body) = post_form(
        &app,
        "/console/mfa/confirm",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &csrf), ("code", &code)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let enabled: bool = sqlx::query_scalar(
        "SELECT totp_enabled FROM console_account c JOIN person p ON p.id = c.person_id
         WHERE p.username = 'manager'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(enabled);

    // A login without the factor is refused, a wrong code too
    let (status, _, _, _) = post_form(
        &app,
        "/console/login",
        None,
        Some(ORIGIN),
        &[
            ("username", "manager"),
            ("password", "manager-pass-1234"),
            ("role", "system_admin"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _, _) = post_form(
        &app,
        "/console/login",
        None,
        Some(ORIGIN),
        &[
            ("username", "manager"),
            ("password", "manager-pass-1234"),
            ("role", "system_admin"),
            ("totp", "000000"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, cookie, _) = post_form(
        &app,
        "/console/login",
        None,
        Some(ORIGIN),
        &[
            ("username", "manager"),
            ("password", "manager-pass-1234"),
            ("role", "system_admin"),
            ("totp", &code),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let cookie = cookie.unwrap();
    let verified: bool = sqlx::query_scalar(
        "SELECT mfa_verified_at IS NOT NULL FROM console_session WHERE person_id =
         (SELECT id FROM person WHERE username = 'manager') ORDER BY expires_at DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(verified);

    // Disabling requires a fresh code (the login code has already been used)
    // and restores password-only login.
    let (_, _, mfa_html) = get(&app, "/console/mfa", Some(&cookie)).await;
    let csrf = extract_csrf(&mfa_html);
    let code = triad_governance::totp::current_code(&secret, now + 30);
    let (status, _, _, _) = post_form(
        &app,
        "/console/mfa/disable",
        Some(&cookie),
        Some(ORIGIN),
        &[("csrf", &csrf), ("code", &code)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, _, _, _) = post_form(
        &app,
        "/console/login",
        None,
        Some(ORIGIN),
        &[
            ("username", "manager"),
            ("password", "manager-pass-1234"),
            ("role", "system_admin"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn external_identity_sync_binds_rebinds_and_merges(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "身份源集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, sources_html) = get(&app, "/console/identity-sources", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&sources_html);
    let (status, _, _, created_body) = post_form(
        &app,
        "/console/identity-sources",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf), ("id", "hr"), ("name", "人力资源系统")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = secret_after(&created_body, "仅显示一次，请交给身份源系统妥善保存");

    let sync = |token: String, body: Value| {
        let app = app.clone();
        async move {
            let response = app
                .clone()
                .oneshot(
                    Request::post("/v1/identity-sources/hr/sync")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        }
    };

    // A wrong credential is refused
    let (status, _) = sync(
        "a".repeat(43),
        json!({"identities": [{"subject": "u-1", "username": "alice"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, created) = sync(
        token.clone(),
        json!({"identities": [
            {"subject": "u-1", "username": "alice"},
            {"subject": "u-2", "username": "bob"}
        ]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["created"], 2);

    // Repeating the sync changes nothing
    let (status, repeated) = sync(
        token.clone(),
        json!({"identities": [{"subject": "u-1", "username": "alice"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(repeated["unchanged"], 1);

    let alice_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'alice'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let bob_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'bob'")
        .fetch_one(&pool)
        .await
        .unwrap();

    // Rebinding moves the external identity to another person
    let (status, _, _, _) = post_form(
        &app,
        "/console/external-identities/rebind",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("source_id", "hr"),
            ("subject", "u-1"),
            ("person_id", &bob_id.to_string()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let rebound: Uuid = sqlx::query_scalar(
        "SELECT person_id FROM external_identity WHERE source_id = 'hr' AND subject = 'u-1'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rebound, bob_id);

    // Merging moves the remaining bindings and disables the source person
    let (status, _, _, _) = post_form(
        &app,
        "/console/people",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("username", "carol"),
            ("organization", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let carol_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'carol'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        "/console/people/merge",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("from_person_id", &bob_id.to_string()),
            ("into_person_id", &carol_id.to_string()),
            ("confirm", "bob"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let merged: Uuid = sqlx::query_scalar(
        "SELECT person_id FROM external_identity WHERE source_id = 'hr' AND subject = 'u-2'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(merged, carol_id);
    let bob_active: bool = sqlx::query_scalar("SELECT active FROM person WHERE id = $1")
        .bind(bob_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!bob_active);
    let alice_active: bool = sqlx::query_scalar("SELECT active FROM person WHERE id = $1")
        .bind(alice_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(alice_active);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn sensitive_writes_require_recent_mfa_verification(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "近期验证集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The session predates the factor, so it carries no verification
    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, mfa_html) = get(&app, "/console/mfa", Some(&sys_cookie)).await;
    let csrf = extract_csrf(&mfa_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/mfa/begin",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let secret: Vec<u8> = sqlx::query_scalar(
        "SELECT totp_secret FROM console_account c JOIN person p ON p.id = c.person_id
         WHERE p.username = 'manager'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let code = triad_governance::totp::current_code(&secret, now);
    let (status, _, _, _) = post_form(
        &app,
        "/console/mfa/confirm",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &csrf), ("code", &code)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey_b64 = URL_SAFE_NO_PAD.encode(keypair.public_key());
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let csrf = extract_csrf(&people_html);
    let register = [
        ("csrf", csrf.as_str()),
        ("id", "app-stepup"),
        ("issuer", "app-stepup-iss"),
        ("signing_public_key", pubkey_b64.as_str()),
        ("capability", "1"),
    ];

    // The sensitive write is challenged until the factor is re-verified
    let (status, _, _, body) = post_form(
        &app,
        "/console/applications",
        Some(&sys_cookie),
        Some(ORIGIN),
        &register,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("需要近期多因素验证"));

    let code = triad_governance::totp::current_code(&secret, now);
    let (status, _, _, _) = post_form(
        &app,
        "/console/mfa/verify",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &csrf),
            ("code", &code),
            ("return_to", "/console/applications"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, _, _, _) = post_form(
        &app,
        "/console/applications",
        Some(&sys_cookie),
        Some(ORIGIN),
        &register,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn rotating_an_application_credential_invalidates_the_old_one(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "凭据轮换集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let person = store::apply_command(
        &pool,
        serde_json::from_value(json!({"command": "create_person", "username": "reader"})).unwrap(),
    )
    .await
    .unwrap();
    let person_id = person["result"]["id"].as_str().unwrap().to_owned();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let registered = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-rotate", "issuer": "app-rotate-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let old_credential = registered["result"]["credential"]
        .as_str()
        .unwrap()
        .to_owned();
    install_workspace_manifest(&pool, "app-rotate").await;
    store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "bind_identity", "application_id": "app-rotate",
            "subject": "reader-sub", "person_id": person_id
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let signed = assertion(&keypair, "app-rotate-iss", "app-rotate", "reader-sub");
    let (status, _) =
        decision_post(&app, "check", &old_credential, &signed, facts("A", false)).await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, apps_html) = get(&app, "/console/applications", Some(&sys_cookie)).await;
    let csrf = extract_csrf(&apps_html);
    let (status, _, _, body) = post_form(
        &app,
        "/console/applications/app-rotate/rotate",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let new_credential = body
        .split(r#"<code id="issued-credential">"#)
        .nth(1)
        .and_then(|rest| rest.split("</code>").next())
        .unwrap()
        .to_owned();
    assert_ne!(new_credential, old_credential);

    let (status, _) =
        decision_post(&app, "check", &old_credential, &signed, facts("A", false)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) =
        decision_post(&app, "check", &new_credential, &signed, facts("A", false)).await;
    assert_eq!(status, StatusCode::OK);

    // Rotate the assertion signing key. The old key remains valid for the
    // transition window; after retirement it stops verifying.
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let new_keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let (status, _, _, _) = post_form(
        &app,
        "/console/applications/key-rotate",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &csrf),
            ("application_id", "app-rotate"),
            ("issuer", "app-rotate-iss"),
            (
                "signing_public_key",
                &URL_SAFE_NO_PAD.encode(new_keypair.public_key()),
            ),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let new_signed = assertion(&new_keypair, "app-rotate-iss", "app-rotate", "reader-sub");
    let (status, _) = decision_post(
        &app,
        "check",
        &new_credential,
        &new_signed,
        facts("A", false),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) =
        decision_post(&app, "check", &new_credential, &signed, facts("A", false)).await;
    assert_eq!(status, StatusCode::OK);

    // The active key is the newest one; retire the old one explicitly by key.
    sqlx::query(
        "UPDATE application_signing_key SET retired_at = clock_timestamp() - interval '1 second'
         WHERE application_id = 'app-rotate' AND public_key <> (
             SELECT public_key FROM application_signing_key
             WHERE application_id = 'app-rotate' ORDER BY not_before DESC LIMIT 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (status, _) =
        decision_post(&app, "check", &new_credential, &signed, facts("A", false)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = decision_post(
        &app,
        "check",
        &new_credential,
        &new_signed,
        facts("A", false),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn branch_sessions_grant_only_roles_opened_to_them(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "角色分配集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let mut sys_csrf = extract_csrf(&people_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/organizations",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("name", "华东分公司"),
            ("parent_id", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let east_id: Uuid = sqlx::query_scalar("SELECT id FROM organization WHERE name = '华东分公司'")
        .fetch_one(&pool)
        .await
        .unwrap();
    for (username, organization) in [
        ("branch-admin", ""),
        ("member", &east_id.to_string()),
        ("outsider", ""),
    ] {
        let (status, _, _, _) = post_form(
            &app,
            "/console/people",
            Some(&sys_cookie),
            Some(ORIGIN),
            &[
                ("csrf", &sys_csrf),
                ("username", username),
                ("organization", organization),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }
    let branch_admin_id: Uuid =
        sqlx::query_scalar("SELECT id FROM person WHERE username = 'branch-admin'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let member_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'member'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let outsider_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'outsider'")
        .fetch_one(&pool)
        .await
        .unwrap();

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let (status, _, _, _) = post_form(
        &app,
        "/console/applications",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("id", "app-branch-role"),
            ("issuer", "app-branch-role-iss"),
            (
                "signing_public_key",
                &URL_SAFE_NO_PAD.encode(keypair.public_key()),
            ),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    install_workspace_manifest(&pool, "app-branch-role").await;

    // The group appoints a branch system admin and defines the role
    let (_, _, appt_html) = get(&app, "/console/appointments", Some(&sys_cookie)).await;
    sys_csrf = extract_csrf(&appt_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/appointments/scoped",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("role", "system_admin"),
            ("organization_id", &east_id.to_string()),
            ("person_id", &branch_admin_id.to_string()),
            ("password", "branch-pass-1234"),
            ("reason", "华东分公司系统管理员"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, sec_html) = get(&app, "/console/appointments", Some(&sec_cookie)).await;
    let sec_csrf = extract_csrf(&sec_html);
    let appoint_op: Uuid = sqlx::query_scalar(
        "SELECT operation_id FROM appointment_change WHERE kind = 'org_appoint' AND status = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/appointments/{appoint_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (_, _, roles_html) = get(&app, "/console/roles", Some(&sys_cookie)).await;
    sys_csrf = extract_csrf(&roles_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/roles/business",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-branch-role"),
            ("id", "analyst"),
            ("name", "分析师"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, _, _, _) = post_form(
        &app,
        "/console/roles/rules",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-branch-role"),
            ("role_id", "analyst"),
            ("action", "workspace.read"),
            ("effect", "allow"),
            (
                "condition",
                &json!({"all": [{"op": "eq", "attribute": "id", "value": "A"}]}).to_string(),
            ),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (branch_cookie, _) = login_scoped(
        &app,
        "branch-admin",
        "branch-pass-1234",
        "system_admin",
        &east_id.to_string(),
    )
    .await;
    let (_, _, branch_html) = get(&app, "/console/roles", Some(&branch_cookie)).await;
    let branch_csrf = extract_csrf(&branch_html);
    let grant = |person_id: Uuid| {
        let app = app.clone();
        let cookie = branch_cookie.clone();
        let csrf = branch_csrf.clone();
        async move {
            post_form(
                &app,
                "/console/roles/grants",
                Some(&cookie),
                Some(ORIGIN),
                &[
                    ("csrf", &csrf),
                    ("application_id", "app-branch-role"),
                    ("role_id", "analyst"),
                    ("subject_kind", "person"),
                    ("person_id", &person_id.to_string()),
                    ("group_id", ""),
                    ("organization_id", ""),
                    ("expires_on", ""),
                    ("reason", "分公司办理"),
                ],
            )
            .await
        }
    };

    // Before the role is opened to the branch, the grant is refused
    let (status, _, _, body) = grant(member_id).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (status, _, _, _) = post_form(
        &app,
        "/console/roles/scopes",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("application_id", "app-branch-role"),
            ("role_id", "analyst"),
            ("organization_id", &east_id.to_string()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // People outside the branch cannot be granted
    let (status, _, _, body) = grant(outsider_id).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // The in-scope grant is accepted and reviewed by the group
    let (status, _, _, body) = grant(member_id).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let grant_op: Uuid =
        sqlx::query_scalar("SELECT operation_id FROM role_grant_change WHERE status = 'pending'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (_, _, sec_roles_html) = get(&app, "/console/roles", Some(&sec_cookie)).await;
    let sec_csrf = extract_csrf(&sec_roles_html);
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/roles/grants/{grant_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let granted_scope: Option<Uuid> =
        sqlx::query_scalar("SELECT organization_id FROM role_grant LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(granted_scope, Some(east_id));
}

fn secret_after(body: &str, label: &str) -> String {
    let marker = format!("<span>{label}</span><code>");
    body.split(&marker)
        .nth(1)
        .and_then(|rest| rest.split("</code>").next())
        .unwrap_or_else(|| panic!("missing secret for {label}"))
        .to_owned()
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn offline_recovery_needs_two_distinct_contacts(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, setup_body) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "离线恢复集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let first_credential = secret_after(&setup_body, "recovery-a");
    let second_credential = secret_after(&setup_body, "recovery-b");

    // Enable MFA so recovery must clear the second factor as well as the password.
    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, mfa_html) = get(&app, "/console/mfa", Some(&sec_cookie)).await;
    let sec_csrf = extract_csrf(&mfa_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/mfa/begin",
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let secret: Vec<u8> = sqlx::query_scalar(
        "SELECT totp_secret FROM console_account c JOIN person p ON p.id = c.person_id
         WHERE p.username = 'security'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let code = triad_governance::totp::current_code(&secret, now);
    let (status, _, _, _) = post_form(
        &app,
        "/console/mfa/confirm",
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("code", &code)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let mfa_enabled: bool = sqlx::query_scalar(
        "SELECT totp_enabled FROM console_account c JOIN person p ON p.id = c.person_id
         WHERE p.username = 'security'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(mfa_enabled);

    // The first contact opens a request to restore the security admin's login
    let (status, _, _, body) = post_form(
        &app,
        "/recovery/requests",
        None,
        Some(ORIGIN),
        &[
            ("contact", "recovery-a"),
            ("credential", &first_credential),
            ("kind", "reset_login"),
            ("target", "security"),
            ("role", ""),
            ("reason", "安全管理员口令遗失"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let request_id = secret_after(&body, "恢复请求标识");

    // The same contact cannot confirm their own request
    let (status, _, _, _) = post_form(
        &app,
        "/recovery/confirm",
        None,
        Some(ORIGIN),
        &[
            ("contact", "recovery-a"),
            ("credential", &first_credential),
            ("request_id", &request_id),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The second contact confirms and the recovery is executed
    let (status, _, _, body) = post_form(
        &app,
        "/recovery/confirm",
        None,
        Some(ORIGIN),
        &[
            ("contact", "recovery-b"),
            ("credential", &second_credential),
            ("request_id", &request_id),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let new_password = body
        .split("新口令（仅显示一次）：")
        .nth(1)
        .and_then(|rest| rest.split("</code>").next())
        .unwrap()
        .to_owned();
    let stored_result: String =
        sqlx::query_scalar("SELECT result FROM recovery_request WHERE id = $1")
            .bind(Uuid::parse_str(&request_id).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_result, "口令与多因素认证已重置");
    assert!(!stored_result.contains(&new_password));

    let (status, _, cookie, _) = post_form(
        &app,
        "/console/login",
        None,
        Some(ORIGIN),
        &[
            ("username", "security"),
            ("password", &new_password),
            ("role", "security_admin"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(cookie.is_some());

    // Both credentials are consumed and cannot be reused
    let (status, _, _, _) = post_form(
        &app,
        "/recovery/requests",
        None,
        Some(ORIGIN),
        &[
            ("contact", "recovery-a"),
            ("credential", &first_credential),
            ("kind", "reset_login"),
            ("target", "security"),
            ("role", ""),
            ("reason", "重复使用"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_event WHERE event_type IN ('recovery.requested', 'recovery.applied')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 2);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn single_sign_on_exchanges_a_one_time_code_for_identity(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "统一登录集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let registered = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-sso", "issuer": "app-sso-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let credential = registered["result"]["credential"]
        .as_str()
        .unwrap()
        .to_owned();
    install_workspace_manifest(&pool, "app-sso").await;

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, apps_html) = get(&app, "/console/applications", Some(&sys_cookie)).await;
    let csrf = extract_csrf(&apps_html);
    let redirect_uri = "https://app.example.com/sso/callback";

    // An unregistered redirect URI is refused
    let (status, _, _) = get(
        &app,
        &format!(
            "/console/sso/authorize?application_id=app-sso&redirect_uri={redirect_uri}&state=xyz"
        ),
        Some(&sys_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _, _) = post_form(
        &app,
        "/console/applications/redirects",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &csrf),
            ("application_id", "app-sso"),
            ("uri", redirect_uri),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, location, _) = get(
        &app,
        &format!(
            "/console/sso/authorize?application_id=app-sso&redirect_uri={redirect_uri}&state=xyz"
        ),
        Some(&sys_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = location.unwrap();
    assert!(location.starts_with(redirect_uri));
    let code = location
        .split("code=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .unwrap()
        .to_owned();

    let exchange = |code: String| {
        let app = app.clone();
        let credential = credential.clone();
        async move {
            let response = app
                .clone()
                .oneshot(
                    Request::post("/v1/apps/app-sso/sso/exchange")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::AUTHORIZATION, format!("Bearer {credential}"))
                        .body(Body::from(
                            json!({"code": code, "redirect_uri": redirect_uri}).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        }
    };

    let (status, identity) = exchange(code.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(identity["username"], "manager");
    let subject = identity["subject"].as_str().unwrap().to_owned();
    assert!(subject.starts_with("sso:"));

    // The code cannot be used twice
    let (status, _) = exchange(code).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // The exchanged identity can be used for decisions
    let signed = assertion(&keypair, "app-sso-iss", "app-sso", &subject);
    let (status, decision) =
        decision_post(&app, "check", &credential, &signed, facts("A", false)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(decision["allowed"], false);
    assert_eq!(decision["reason"], "no_matching_allow");
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn service_identity_and_delegation_are_recorded(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "服务身份集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let person = store::apply_command(
        &pool,
        serde_json::from_value(json!({"command": "create_person", "username": "reader"})).unwrap(),
    )
    .await
    .unwrap();
    let person_id = person["result"]["id"].as_str().unwrap().to_owned();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let registered = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-service", "issuer": "app-service-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let credential = registered["result"]["credential"]
        .as_str()
        .unwrap()
        .to_owned();
    store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "bind_identity", "application_id": "app-service",
            "subject": "reader-sub", "person_id": person_id
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let signed = assertion(&keypair, "app-service-iss", "app-service", "reader-sub");
    install_workspace_manifest(&pool, "app-service").await;

    let service_check = |credential: String, body: Value| {
        let app = app.clone();
        async move {
            let response = app
                .clone()
                .oneshot(
                    Request::post("/v1/decisions/service-check")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::AUTHORIZATION, format!("Bearer {credential}"))
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        }
    };
    let resource = json!({"id": "A", "organization_id": null, "owner_subject": "owner",
                         "active_member": false, "active": true});

    // Without a granted action the service identity is refused
    let (status, _) = service_check(
        credential.clone(),
        json!({"action": "workspace.read", "resource": resource}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, apps_html) = get(&app, "/console/applications", Some(&sys_cookie)).await;
    let csrf = extract_csrf(&apps_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/applications/service-actions",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &csrf),
            ("application_id", "app-service"),
            ("action", "workspace.read"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // A policy rule for the service subject allows the call
    let (_, _, policies_html) = get(
        &app,
        "/console/policies?application_id=app-service",
        Some(&sys_cookie),
    )
    .await;
    let csrf = extract_csrf(&policies_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/policies/rules",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &csrf),
            ("application_id", "app-service"),
            ("id", "service-read"),
            ("action", "workspace.read"),
            ("effect", "allow"),
            ("condition_attribute", "id"),
            ("condition_op", "eq"),
            ("condition_value", "A"),
            ("condition", ""),
            ("subject_kind", "service"),
            ("organization_id", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, _, _, _) = post_form(
        &app,
        "/console/policies/publish",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &csrf),
            ("application_id", "app-service"),
            ("reason", "服务身份只读"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, sec_html) = get(
        &app,
        "/console/policies?application_id=app-service",
        Some(&sec_cookie),
    )
    .await;
    let sec_csrf = extract_csrf(&sec_html);
    let publish_op: Uuid =
        sqlx::query_scalar("SELECT operation_id FROM policy_change WHERE status = 'pending'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/policies/{publish_op}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, decision) = service_check(
        credential.clone(),
        json!({"action": "workspace.read", "resource": resource}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(decision["allowed"], true);

    // Delegation is recorded, and may not name another principal
    let (status, _) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        json!({"action": "workspace.read", "resource": resource,
               "delegation": {"task_id": "job-1", "agent": "worker-7", "on_behalf_of": "reader-sub"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let recorded: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM audit_event
         WHERE event_type = 'decision.checked' AND details->'decision'->'delegation'->>'task_id' = 'job-1')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(recorded);

    let (status, _) = decision_post(
        &app,
        "check",
        &credential,
        &signed,
        json!({"action": "workspace.read", "resource": resource,
               "delegation": {"task_id": "job-2", "on_behalf_of": "someone-else"}}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn audit_retention_prunes_and_digest_verifies(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "留存集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The default retention is one year and can be changed by the group
    let default_days: i32 = sqlx::query_scalar("SELECT audit_retention_days FROM installation")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(default_days, 365);
    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, policy_html) = get(&app, "/console/audit-policy", Some(&sys_cookie)).await;
    let csrf = extract_csrf(&policy_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/audit-policy/retention",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &csrf), ("days", "30")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let days: i32 = sqlx::query_scalar("SELECT audit_retention_days FROM installation")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(days, 30);

    // The digest covers the stored trail and stays stable for the same content
    let before = store::audit_digest(&pool).await.unwrap();
    let again = store::audit_digest(&pool).await.unwrap();
    assert_eq!(before["digest"], again["digest"]);
    assert!(before["events"].as_u64().unwrap() > 0);

    // Events past the retention are removed, and the digest changes accordingly
    sqlx::query("UPDATE audit_event SET occurred_at = clock_timestamp() - interval '90 days'")
        .execute(&pool)
        .await
        .unwrap();
    let pruned = store::prune_audit(&pool).await.unwrap();
    assert!(pruned["removed"].as_u64().unwrap() > 0);
    let after = store::audit_digest(&pool).await.unwrap();
    assert_ne!(before["digest"], after["digest"]);
    assert_eq!(after["events"].as_u64().unwrap(), 0);

    // Zero keeps everything
    sqlx::query("UPDATE installation SET audit_retention_days = 0")
        .execute(&pool)
        .await
        .unwrap();
    let kept = store::prune_audit(&pool).await.unwrap();
    assert_eq!(kept["removed"], 0);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn scim_syncs_users_and_groups(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "SCIM 集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, sources_html) = get(&app, "/console/identity-sources", Some(&sys_cookie)).await;
    let csrf = extract_csrf(&sources_html);
    let (status, _, _, created_body) = post_form(
        &app,
        "/console/identity-sources",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &csrf), ("id", "scim-src"), ("name", "SCIM 目录")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = secret_after(&created_body, "仅显示一次，请交给身份源系统妥善保存");

    let scim_call = |method: &'static str, path: String, token: String, body: Value| {
        let app = app.clone();
        async move {
            let request = if method == "get" {
                Request::get(path)
            } else if method == "delete" {
                Request::delete(path)
            } else if method == "put" {
                Request::put(path).header(header::CONTENT_TYPE, "application/json")
            } else {
                Request::post(path).header(header::CONTENT_TYPE, "application/json")
            };
            let response = app
                .clone()
                .oneshot(
                    request
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 32768).await.unwrap();
            (
                status,
                serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
            )
        }
    };

    // A wrong credential is refused
    let (status, _) = scim_call(
        "get",
        "/scim/v2/Users".to_owned(),
        "b".repeat(43),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, created) = scim_call(
        "post",
        "/scim/v2/Users".to_owned(),
        token.clone(),
        json!({"userName": "alice", "externalId": "scim-alice"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["id"], "scim-alice");

    // The same external identifier cannot be created twice
    let (status, _) = scim_call(
        "post",
        "/scim/v2/Users".to_owned(),
        token.clone(),
        json!({"userName": "alice2", "externalId": "scim-alice"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, listed) =
        scim_call("get", "/scim/v2/Users".to_owned(), token.clone(), json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["totalResults"], 1);

    let (status, group) = scim_call(
        "post",
        "/scim/v2/Groups".to_owned(),
        token.clone(),
        json!({"displayName": "分析组", "members": [{"value": "scim-alice"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let group_id = group["id"].as_str().unwrap().to_owned();

    let (status, read) = scim_call(
        "get",
        format!("/scim/v2/Groups/{group_id}"),
        token.clone(),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read["members"][0]["value"], "scim-alice");

    // Deactivating the user removes their console sessions and group membership stays
    let (status, _) = scim_call(
        "delete",
        "/scim/v2/Users/scim-alice".to_owned(),
        token.clone(),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let active: bool = sqlx::query_scalar("SELECT active FROM person WHERE username = 'alice'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!active);

    let (status, _) = scim_call(
        "delete",
        format!("/scim/v2/Groups/{group_id}"),
        token,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn capability_manifest_cannot_invalidate_existing_rules(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "能力回退集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let person = store::apply_command(
        &pool,
        serde_json::from_value(json!({"command": "create_person", "username": "reader"})).unwrap(),
    )
    .await
    .unwrap();
    let person_id = person["result"]["id"].as_str().unwrap().to_owned();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-guard", "issuer": "app-guard-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, page_html) = get(
        &app,
        "/console/capabilities?application_id=app-guard",
        Some(&sys_cookie),
    )
    .await;
    let csrf = extract_csrf(&page_html);
    let publish = |manifest: String| {
        let app = app.clone();
        let cookie = sys_cookie.clone();
        let csrf = csrf.clone();
        async move {
            post_form(
                &app,
                "/console/capabilities/publish",
                Some(&cookie),
                Some(ORIGIN),
                &[
                    ("csrf", &csrf),
                    ("application_id", "app-guard"),
                    ("manifest", &manifest),
                    ("reason", "规则保护测试"),
                ],
            )
            .await
        }
    };
    let manifest_with_classification = json!({
        "actions": [{"id": "workspace.read", "resource_type": "workspace"}],
        "resource_types": [{"id": "workspace", "attributes": [
            {"name": "id", "type": "string", "source": "state"},
            {"name": "classification", "type": "string", "source": "state"},
            {"name": "active", "type": "boolean", "source": "state"}
        ]}]
    });
    let (status, _, _, _) = publish(manifest_with_classification.to_string()).await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    for rule in [
        json!({
            "command": "create_grant", "action": "workspace.read",
            "application_id": "app-guard",
            "person_id": person_id, "effect": "allow",
            "scope": {"all": [{"op": "eq", "attribute": "id", "value": "A"}]}
        }),
        json!({
            "command": "create_grant", "action": "workspace.read",
            "application_id": "app-guard",
            "person_id": person_id, "effect": "deny",
            "scope": {"all": [{"op": "eq", "attribute": "classification", "value": "secret"}]}
        }),
    ] {
        store::apply_command(&pool, serde_json::from_value(rule).unwrap())
            .await
            .unwrap();
    }

    // Publishing a manifest that drops an attribute used by the deny rule must
    // be refused instead of silently turning the deny into a non-match.
    let manifest_without_classification = json!({
        "actions": [{"id": "workspace.read", "resource_type": "workspace"}],
        "resource_types": [{"id": "workspace", "attributes": [
            {"name": "id", "type": "string", "source": "state"},
            {"name": "active", "type": "boolean", "source": "state"}
        ]}]
    });
    let (status, _, _, body) = publish(manifest_without_classification.to_string()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("能力清单与现有规则冲突"), "{body}");
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn deactivation_paths_respect_appointments(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "停用保护集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let security_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'security'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let csrf = extract_csrf(&people_html);

    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/people/{security_id}/disable"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let alice = store::apply_command(
        &pool,
        serde_json::from_value(json!({"command": "create_person", "username": "alice"})).unwrap(),
    )
    .await
    .unwrap();
    let alice_id = alice["result"]["id"].as_str().unwrap().to_owned();
    let (status, _, _, _) = post_form(
        &app,
        "/console/people/merge",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &csrf),
            ("from_person_id", &security_id.to_string()),
            ("into_person_id", &alice_id),
            ("confirm", "security"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let active: bool = sqlx::query_scalar("SELECT active FROM person WHERE id = $1")
        .bind(security_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(active);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn scoped_audit_admin_cannot_read_global_audit(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "机构审计集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let organization = store::apply_command(
        &pool,
        serde_json::from_value(json!({"command": "create_organization", "name": "华东"})).unwrap(),
    )
    .await
    .unwrap();
    let organization_id = organization["result"]["id"].as_str().unwrap().to_owned();
    let auditor_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'auditor'")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO appointment (id, role, person_id, organization_id)
         VALUES ($1, 'audit_admin', $2, $3)",
    )
    .bind(Uuid::new_v4())
    .bind(auditor_id)
    .bind(Uuid::parse_str(&organization_id).unwrap())
    .execute(&pool)
    .await
    .unwrap();

    let (cookie, _) = login_scoped(
        &app,
        "auditor",
        "auditor-pass-1234",
        "audit_admin",
        &organization_id,
    )
    .await;
    let (status, _, _) = get(&app, "/console/audit", Some(&cookie)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = get(&app, "/console/audit/export?format=csv", Some(&cookie)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn recovery_credential_rotation_requires_security_approval(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "恢复轮换集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, page) = get(&app, "/console/recovery-rotation", Some(&sys_cookie)).await;
    let csrf = extract_csrf(&page);
    let (status, location, _, _) = post_form(
        &app,
        "/console/recovery/credentials",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.unwrap().contains("notice=submitted"));
    let pending: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM recovery_credential_rotation WHERE status = 'pending')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(pending);

    // A second request is refused while one is pending.
    let (status, _, _, _) = post_form(
        &app,
        "/console/recovery/credentials",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (sec_cookie, _) = login(&app, "security", "security-pass-1234", "security_admin").await;
    let (_, _, page) = get(&app, "/console/recovery-rotation", Some(&sec_cookie)).await;
    let sec_csrf = extract_csrf(&page);
    let operation_id: Uuid = sqlx::query_scalar(
        "SELECT operation_id FROM recovery_credential_rotation WHERE status = 'pending'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, _, _, body) = post_form(
        &app,
        &format!("/console/recovery-rotation/{operation_id}/approve"),
        Some(&sec_cookie),
        Some(ORIGIN),
        &[("csrf", &sec_csrf), ("decision_reason", "同意轮换")],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("恢复凭据已轮换"));
    let applied: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM recovery_credential_rotation WHERE status = 'applied')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(applied);
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn existing_person_org_assignment_and_duplicate_notice(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "人员组织调整集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&people_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/organizations",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf), ("name", "目标部门"), ("parent_id", "")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let org_id: Uuid = sqlx::query_scalar("SELECT id FROM organization WHERE name = '目标部门'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let person_id = |username: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM person WHERE username = $1")
                .bind(username)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let manager_id = person_id("manager").await;
    let security_id = person_id("security").await;
    let recovery_id = person_id("recovery-a").await;

    // Appointees and recovery contacts are protected: their rows expose no operations.
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    assert!(people_html.contains("三员任命"));
    assert!(people_html.contains("恢复联系人"));
    assert!(people_html.contains("不可操作"));
    assert!(!people_html.contains(&format!(r##"id="person-org-{manager_id}""##)));
    assert!(!people_html.contains(&format!(r##"id="person-org-{security_id}""##)));
    assert!(!people_html.contains(&format!(r##"id="person-org-{recovery_id}""##)));
    assert!(!people_html.contains(&format!(
        r##"action="/console/people/{recovery_id}/disable""##
    )));

    // A regular person can be registered and offers organization/disable actions.
    let (status, _, _, _) = post_form(
        &app,
        "/console/people",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("username", "regular"),
            ("organization", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let regular_id = person_id("regular").await;
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    assert!(people_html.contains(&format!(r##"id="person-org-{regular_id}""##)));

    // Registering an existing regular identifier returns inline guidance and leaves it untouched.
    let (status, location, _, _) = post_form(
        &app,
        "/console/people",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("username", "regular"),
            ("organization", &org_id.to_string()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/console/people?notice=person_exists&q=regular")
    );
    let (status, _, html) = get(
        &app,
        "/console/people?notice=person_exists&q=regular",
        Some(&sys_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("人员标识已存在"));
    assert!(html.contains(r##"class="notice warn""##));
    assert!(html.contains("调整组织"));
    let untouched: Option<Uuid> =
        sqlx::query_scalar("SELECT organization_id FROM person WHERE id = $1")
            .bind(regular_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(untouched, None);

    // Registering a protected identifier explains the protection instead of suggesting changes.
    let (status, location, _, _) = post_form(
        &app,
        "/console/people",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("username", "recovery-a"),
            ("organization", &org_id.to_string()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/console/people?notice=person_exists_protected&q=recovery-a")
    );
    let (status, _, html) = get(
        &app,
        "/console/people?notice=person_exists_protected&q=recovery-a",
        Some(&sys_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("受系统保护"));
    assert!(!html.contains("可点击「调整组织」"));
    let untouched_recovery: Option<Uuid> =
        sqlx::query_scalar("SELECT organization_id FROM person WHERE id = $1")
            .bind(recovery_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(untouched_recovery, None);

    // Assigning a regular person to an organization updates the row, bumps the
    // authorization version and records an audit event with before/after values.
    let version_before: i64 = sqlx::query_scalar("SELECT authorization_version FROM installation")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (status, location, _, _) = post_form(
        &app,
        &format!("/console/people/{regular_id}/organization"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf), ("organization", &org_id.to_string())],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/console/people?notice=person_org_changed")
    );
    let assigned: Option<Uuid> =
        sqlx::query_scalar("SELECT organization_id FROM person WHERE id = $1")
            .bind(regular_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(assigned, Some(org_id));
    let version_after: i64 = sqlx::query_scalar("SELECT authorization_version FROM installation")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(version_after > version_before);
    let details: Value = sqlx::query_scalar(
        "SELECT details FROM audit_event WHERE event_type = 'person.organization_changed'
         ORDER BY occurred_at DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(details["username"], "regular");
    assert_eq!(details["from_organization_id"], Value::Null);
    assert_eq!(details["to_organization_id"], json!(org_id.to_string()));

    // Unknown organizations fail cleanly and unassigning is supported for group admins.
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/people/{regular_id}/organization"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf), ("organization", "not-a-uuid")],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/people/{regular_id}/organization"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("organization", &Uuid::new_v4().to_string()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/people/{regular_id}/organization"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf), ("organization", "")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let unassigned: Option<Uuid> =
        sqlx::query_scalar("SELECT organization_id FROM person WHERE id = $1")
            .bind(regular_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(unassigned, None);

    // Protected people reject forged organization changes and disables.
    for (protected_id, expected) in [(&security_id, "三员岗位"), (&recovery_id, "恢复联系人")]
    {
        let (status, _, _, body) = post_form(
            &app,
            &format!("/console/people/{protected_id}/organization"),
            Some(&sys_cookie),
            Some(ORIGIN),
            &[("csrf", &sys_csrf), ("organization", &org_id.to_string())],
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(body.contains(expected), "{body}");
    }
    let (status, _, _, body) = post_form(
        &app,
        &format!("/console/people/{security_id}/disable"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("三员岗位"));
    let (status, _, _, body) = post_form(
        &app,
        &format!("/console/people/{recovery_id}/disable"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("恢复联系人"));
    let protected_untouched: (Option<Uuid>, bool) =
        sqlx::query_as("SELECT organization_id, active FROM person WHERE id = $1")
            .bind(recovery_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(protected_untouched, (None, true));
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn unified_person_login_forces_password_change_and_sso_binds(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "统一身份集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let registered = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "register_app", "id": "app-sso", "issuer": "app-sso-iss",
            "signing_public_key": URL_SAFE_NO_PAD.encode(keypair.public_key())
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let credential = registered["result"]["credential"]
        .as_str()
        .unwrap()
        .to_owned();
    install_workspace_manifest(&pool, "app-sso").await;

    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&people_html);
    let (status, location, _, _) = post_form(
        &app,
        "/console/people",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("username", "li-ming"),
            ("organization", ""),
            ("password", "initial-pass-1234"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/console/people?notice=person_account_added")
    );
    let person_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'li-ming'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let must_change: bool =
        sqlx::query_scalar("SELECT must_change_password FROM console_account WHERE person_id = $1")
            .bind(person_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(must_change);

    let (_, _, apps_html) = get(&app, "/console/applications", Some(&sys_cookie)).await;
    let apps_csrf = extract_csrf(&apps_html);
    let redirect_uri = "https://app.example.com/sso/callback";
    let (status, _, _, _) = post_form(
        &app,
        "/console/applications/redirects",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &apps_csrf),
            ("application_id", "app-sso"),
            ("uri", redirect_uri),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let authorize = format!(
        "/console/sso/authorize?application_id=app-sso&redirect_uri={redirect_uri}&state=xyz"
    );

    let (status, location, _) = get(&app, &authorize, None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = location.unwrap();
    assert!(location.starts_with("/login?next="), "{location}");

    let (status, _, cookie, body) = post_form(
        &app,
        "/login",
        None,
        Some(ORIGIN),
        &[
            ("username", "li-ming"),
            ("password", "wrong-pass-1234"),
            ("next", &authorize),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(cookie.is_none());
    assert!(body.contains("人员标识、口令或验证码不正确"));

    let (status, location, cookie, _) = post_form(
        &app,
        "/login",
        None,
        Some(ORIGIN),
        &[
            ("username", "li-ming"),
            ("password", "initial-pass-1234"),
            ("next", &authorize),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        location
            .as_deref()
            .unwrap()
            .starts_with("/account/password?required=1&next="),
        "{location:?}"
    );
    let person_cookie = cookie.unwrap();
    assert!(person_cookie.starts_with("__Host-triad_identity_session="));

    let (status, location, _) = get(&app, "/account", Some(&person_cookie)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        location
            .as_deref()
            .unwrap()
            .starts_with("/account/password?required=1")
    );
    let (status, _, password_html) = get(
        &app,
        "/account/password?required=1&next=%2Faccount",
        Some(&person_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(password_html.contains("首次登录需先修改初始口令"));
    let person_csrf = extract_csrf(&password_html);

    let (status, location, _, _) = post_form(
        &app,
        "/account/password",
        Some(&person_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &person_csrf),
            ("current_password", "initial-pass-1234"),
            ("new_password", "changed-pass-1234"),
            ("confirm_password", "changed-pass-1234"),
            ("next", "/account"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/account?notice=password_changed")
    );
    let must_change: bool =
        sqlx::query_scalar("SELECT must_change_password FROM console_account WHERE person_id = $1")
            .bind(person_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!must_change);

    let (status, _, account_html) = get(&app, "/account", Some(&person_cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(account_html.contains("li-ming"));
    let (status, location, _) = get(&app, "/console/people", Some(&person_cookie)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location.as_deref(), Some("/console/login"));

    let (status, location, _) = get(&app, &authorize, Some(&person_cookie)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = location.unwrap();
    assert!(location.starts_with(redirect_uri));
    let code = location
        .split("code=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .unwrap()
        .to_owned();
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/apps/app-sso/sso/exchange")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {credential}"))
                .body(Body::from(
                    json!({"code": code, "redirect_uri": redirect_uri}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
    let identity: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(identity["person_id"], person_id.to_string());
    assert_eq!(identity["username"], "li-ming");
    let subject = identity["subject"].as_str().unwrap();
    assert_eq!(subject, format!("sso:{person_id}"));
    let bound: Uuid = sqlx::query_scalar(
        "SELECT person_id FROM identity_binding
         WHERE application_id = 'app-sso' AND subject = $1",
    )
    .bind(subject)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(bound, person_id);

    let (status, _, _, _) = post_form(
        &app,
        "/login",
        None,
        Some(ORIGIN),
        &[
            ("username", "li-ming"),
            ("password", "initial-pass-1234"),
            ("next", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (_, _, account_html) = get(&app, "/account", Some(&person_cookie)).await;
    let logout_csrf = extract_csrf(&account_html);
    let (status, location, _, _) = post_form(
        &app,
        "/logout",
        Some(&person_cookie),
        Some(ORIGIN),
        &[("csrf", &logout_csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location.as_deref(), Some("/login?notice=logged_out"));
    let (status, location, _) = get(&app, "/account", Some(&person_cookie)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location.as_deref(), Some("/login?next=%2Faccount"));
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn account_provisioning_import_sync_and_scim_create_login_accounts(pool: PgPool) {
    let app = build_app(pool.clone());
    let (status, _, _, _) = post_form(
        &app,
        "/console/setup",
        None,
        Some(ORIGIN),
        &[
            ("setup_token", SETUP_TOKEN),
            ("name", "账号开通集团"),
            ("mode", "strict"),
            ("system_admin", "manager"),
            ("system_password", "manager-pass-1234"),
            ("security_admin", "security"),
            ("security_password", "security-pass-1234"),
            ("audit_admin", "auditor"),
            ("audit_password", "auditor-pass-1234"),
            ("recovery_first", "recovery-a"),
            ("recovery_second", "recovery-b"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (sys_cookie, _) = login(&app, "manager", "manager-pass-1234", "system_admin").await;
    let (_, _, people_html) = get(&app, "/console/people", Some(&sys_cookie)).await;
    let sys_csrf = extract_csrf(&people_html);
    let (status, _, _, _) = post_form(
        &app,
        "/console/organizations",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            ("name", "文档审计部"),
            ("parent_id", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let organization_id: Uuid =
        sqlx::query_scalar("SELECT id FROM organization WHERE name = '文档审计部'")
            .fetch_one(&pool)
            .await
            .unwrap();

    let csv = "username,initial_password,organization\ncsv-alice,initial-csv-pass-1234,文档审计部\ncsv-bob,,\n";
    let (status, _, _, body) = post_form(
        &app,
        "/console/people/accounts/import",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf), ("csv", csv)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("登录账号已导入"), "{body}");
    assert!(body.contains("csv-alice"));
    assert!(body.contains("csv-bob"));
    let alice_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'csv-alice'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let alice_org: Option<Uuid> =
        sqlx::query_scalar("SELECT organization_id FROM person WHERE id = $1")
            .bind(alice_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(alice_org, Some(organization_id));
    let bob_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'csv-bob'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let generated_password = extract_between(&body, "csv-bob,", "\n").trim().to_owned();
    assert_eq!(generated_password.len(), 16);
    for person_id in [alice_id, bob_id] {
        let must_change: bool = sqlx::query_scalar(
            "SELECT must_change_password FROM console_account WHERE person_id = $1",
        )
        .bind(person_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(must_change);
    }
    let (status, location, cookie, _) = post_form(
        &app,
        "/login",
        None,
        Some(ORIGIN),
        &[
            ("username", "csv-bob"),
            ("password", &generated_password),
            ("next", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        location
            .as_deref()
            .unwrap()
            .starts_with("/account/password?required=1")
    );
    assert!(cookie.is_some());

    let (status, _, _, body) = post_form(
        &app,
        "/console/people/accounts/import",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sys_csrf),
            (
                "csv",
                "username,initial_password\ncsv-alice,another-pass-1234\n",
            ),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("已有登录账号"), "{body}");

    let (_, _, sources_html) = get(&app, "/console/identity-sources", Some(&sys_cookie)).await;
    let sources_csrf = extract_csrf(&sources_html);
    let (status, _, _, created_body) = post_form(
        &app,
        "/console/identity-sources",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sources_csrf),
            ("id", "hr"),
            ("name", "人力资源系统"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let hr_token = secret_after(&created_body, "仅显示一次，请交给身份源系统妥善保存");
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/identity-sources/hr/sync")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {hr_token}"))
                .body(Body::from(
                    json!({"identities": [{
                        "subject": "hr-1", "username": "hr-alice",
                        "password": "hr-initial-pass-1234"
                    }]})
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
    let synced: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(synced["accounts_created"], 1);
    let hr_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'hr-alice'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let must_change: bool =
        sqlx::query_scalar("SELECT must_change_password FROM console_account WHERE person_id = $1")
            .bind(hr_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(must_change);
    let (status, location, hr_cookie, _) = post_form(
        &app,
        "/login",
        None,
        Some(ORIGIN),
        &[
            ("username", "hr-alice"),
            ("password", "hr-initial-pass-1234"),
            ("next", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        location
            .as_deref()
            .unwrap()
            .starts_with("/account/password?required=1")
    );
    let hr_cookie = hr_cookie.unwrap();

    let (status, _, _, created_body) = post_form(
        &app,
        "/console/identity-sources",
        Some(&sys_cookie),
        Some(ORIGIN),
        &[
            ("csrf", &sources_csrf),
            ("id", "scim-src"),
            ("name", "SCIM 目录"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let scim_token = secret_after(&created_body, "仅显示一次，请交给身份源系统妥善保存");
    let response = app
        .clone()
        .oneshot(
            Request::post("/scim/v2/Users")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {scim_token}"))
                .body(Body::from(
                    json!({
                        "userName": "scim-alice", "externalId": "scim-1",
                        "password": "scim-initial-pass-1234"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let scim_id: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'scim-alice'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let must_change: bool =
        sqlx::query_scalar("SELECT must_change_password FROM console_account WHERE person_id = $1")
            .bind(scim_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(must_change);
    let (status, location, _, _) = post_form(
        &app,
        "/login",
        None,
        Some(ORIGIN),
        &[
            ("username", "scim-alice"),
            ("password", "scim-initial-pass-1234"),
            ("next", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        location
            .as_deref()
            .unwrap()
            .starts_with("/account/password?required=1")
    );

    let (status, _, _, _) = post_form(
        &app,
        &format!("/console/people/{hr_id}/login-password"),
        Some(&sys_cookie),
        Some(ORIGIN),
        &[("csrf", &sys_csrf), ("password", "reset-hr-pass-1234")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, location, _) = get(&app, "/account", Some(&hr_cookie)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location.as_deref(), Some("/login?next=%2Faccount"));
    let (status, location, _, _) = post_form(
        &app,
        "/login",
        None,
        Some(ORIGIN),
        &[
            ("username", "hr-alice"),
            ("password", "reset-hr-pass-1234"),
            ("next", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        location
            .as_deref()
            .unwrap()
            .starts_with("/account/password?required=1")
    );
}
