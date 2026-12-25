use std::{
    collections::HashSet,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction, types::Json as PgJson};

use crate::{
    capability::{Manifest, PushdownCapability},
    condition::{Condition, ConditionFilter, Predicate},
    policy::Outcome,
    store::{application_manifest, audit, check_text, credential_digest},
};

const ASSERTION_LIFETIME: u64 = 60;
const POLICY_VERSION: u32 = 1;
const BATCH_LIMIT: usize = 100;

pub fn router(pool: PgPool) -> Router {
    Router::new()
        .route("/livez", get(|| async { StatusCode::NO_CONTENT }))
        .route("/readyz", get(ready))
        .route("/metrics", get(metrics))
        .route("/v1/decisions/check", post(check))
        .route("/v1/decisions/service-check", post(service_check))
        .route("/v1/decisions/filter", post(filter))
        .route(
            "/v1/decisions/batch",
            post(batch).layer(DefaultBodyLimit::max(65536)),
        )
        .route("/v1/apps/{app_id}/menu", get(menu))
        .route("/v1/apps/{app_id}/capability", get(capability))
        .layer(DefaultBodyLimit::max(8192))
        .layer(middleware::map_response(no_store))
        .with_state(pool)
}

pub(crate) async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

const RUNTIME_PRIVILEGES: &[(&str, &str)] = &[
    ("installation", "SELECT"),
    ("application", "SELECT"),
    ("application", "INSERT"),
    ("application", "UPDATE"),
    ("identity_binding", "SELECT"),
    ("identity_binding", "INSERT"),
    ("identity_binding", "UPDATE"),
    ("identity_binding", "DELETE"),
    ("person", "SELECT"),
    ("person", "INSERT"),
    ("person", "UPDATE"),
    ("action_grant", "SELECT"),
    ("action_grant", "INSERT"),
    ("action_grant", "DELETE"),
    ("organization", "SELECT"),
    ("organization", "INSERT"),
    ("menu_item", "SELECT"),
    ("menu_item", "INSERT"),
    ("menu_item", "UPDATE"),
    ("menu_item", "DELETE"),
    ("menu_publication", "SELECT"),
    ("menu_publication", "INSERT"),
    ("menu_publication", "UPDATE"),
    ("menu_draft_state", "SELECT"),
    ("menu_draft_state", "INSERT"),
    ("menu_change", "SELECT"),
    ("menu_change", "INSERT"),
    ("menu_change", "UPDATE"),
    ("policy_rule", "SELECT"),
    ("policy_rule", "INSERT"),
    ("policy_rule", "UPDATE"),
    ("policy_rule", "DELETE"),
    ("policy_publication", "SELECT"),
    ("policy_publication", "INSERT"),
    ("policy_publication", "UPDATE"),
    ("policy_draft_state", "SELECT"),
    ("policy_draft_state", "INSERT"),
    ("policy_change", "SELECT"),
    ("policy_change", "INSERT"),
    ("policy_change", "UPDATE"),
    ("application_capability", "SELECT"),
    ("application_capability", "INSERT"),
    ("audit_event", "INSERT"),
    ("audit_event", "SELECT"),
    ("audit_summary", "INSERT"),
    ("audit_summary", "UPDATE"),
    ("audit_policy", "SELECT"),
    ("audit_policy", "INSERT"),
    ("audit_policy", "UPDATE"),
    ("audit_policy", "DELETE"),
    ("managed_operation", "SELECT"),
    ("managed_operation", "INSERT"),
    ("managed_operation", "UPDATE"),
    ("business_role", "SELECT"),
    ("business_role", "INSERT"),
    ("business_role_rule", "SELECT"),
    ("business_role_rule", "INSERT"),
    ("business_role_rule", "DELETE"),
    ("business_role_scope", "SELECT"),
    ("business_role_scope", "INSERT"),
    ("business_role_scope", "DELETE"),
    ("role_grant", "SELECT"),
    ("role_grant", "INSERT"),
    ("role_grant", "UPDATE"),
    ("role_grant", "DELETE"),
    ("role_grant_change", "SELECT"),
    ("role_grant_change", "INSERT"),
    ("role_grant_change", "UPDATE"),
    ("member_group", "SELECT"),
    ("member_group", "INSERT"),
    ("member_group", "UPDATE"),
    ("member_group", "DELETE"),
    ("member_group_person", "SELECT"),
    ("member_group_person", "INSERT"),
    ("member_group_person", "DELETE"),
    ("console_account", "SELECT"),
    ("console_account", "INSERT"),
    ("console_account", "UPDATE"),
    ("console_session", "SELECT"),
    ("console_session", "INSERT"),
    ("console_session", "DELETE"),
    ("person_session", "SELECT"),
    ("person_session", "INSERT"),
    ("person_session", "DELETE"),
    ("appointment", "SELECT"),
    ("appointment", "INSERT"),
    ("appointment", "UPDATE"),
    ("appointment", "DELETE"),
    ("appointment_change", "SELECT"),
    ("appointment_change", "INSERT"),
    ("appointment_change", "UPDATE"),
    ("mode_change", "SELECT"),
    ("mode_change", "INSERT"),
    ("mode_change", "UPDATE"),
    ("authorization_level_policy", "SELECT"),
    ("authorization_level_policy", "INSERT"),
    ("authorization_level_policy", "UPDATE"),
    ("authorization_level_change", "SELECT"),
    ("authorization_level_change", "INSERT"),
    ("authorization_level_change", "UPDATE"),
    ("governance_approval", "SELECT"),
    ("governance_approval", "INSERT"),
    ("governance_approval", "UPDATE"),
    ("recovery_contact", "SELECT"),
    ("recovery_contact", "INSERT"),
    ("recovery_credential", "SELECT"),
    ("recovery_credential", "INSERT"),
    ("recovery_credential", "UPDATE"),
    ("recovery_request", "SELECT"),
    ("recovery_request", "INSERT"),
    ("recovery_request", "UPDATE"),
    ("identity_source", "SELECT"),
    ("identity_source", "INSERT"),
    ("identity_source", "UPDATE"),
    ("external_identity", "SELECT"),
    ("external_identity", "INSERT"),
    ("external_identity", "UPDATE"),
    ("application_redirect", "SELECT"),
    ("application_redirect", "INSERT"),
    ("application_redirect", "DELETE"),
    ("application_service_action", "SELECT"),
    ("application_service_action", "INSERT"),
    ("application_service_action", "DELETE"),
    ("sso_code", "SELECT"),
    ("sso_code", "INSERT"),
    ("sso_code", "UPDATE"),
];

async fn ready(State(pool): State<PgPool>) -> Result<StatusCode, ApiError> {
    let tables: Vec<String> = RUNTIME_PRIVILEGES
        .iter()
        .map(|(table, _)| (*table).to_owned())
        .collect();
    let privileges: Vec<String> = RUNTIME_PRIVILEGES
        .iter()
        .map(|(_, privilege)| (*privilege).to_owned())
        .collect();
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT FROM installation)
            AND (SELECT coalesce(bool_and(has_table_privilege(current_user, t, p)), true)
                 FROM unnest($1::text[], $2::text[]) AS required(t, p))",
    )
    .bind(&tables)
    .bind(&privileges)
    .fetch_one(&pool)
    .await?
    .then_some(StatusCode::NO_CONTENT)
    .ok_or(ApiError::Uninitialized)
}

async fn metrics() -> Response {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        crate::metrics::render(),
    )
        .into_response()
}

/// Background work names the task, the agent that runs it and the principal it
/// acts for; the principal must be the asserted subject.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delegation {
    #[serde(default)]
    task_id: Option<String>,
    #[serde(default)]
    agent: Option<String>,
    #[serde(default)]
    on_behalf_of: Option<String>,
}

impl Delegation {
    fn validate(&self, subject: &str) -> Result<(), ApiError> {
        for value in [&self.task_id, &self.agent, &self.on_behalf_of]
            .into_iter()
            .flatten()
        {
            check_text(value, 100).map_err(|_| ApiError::InvalidFacts)?;
        }
        match &self.on_behalf_of {
            Some(principal) if principal != subject => Err(ApiError::InvalidFacts),
            _ => Ok(()),
        }
    }

    fn details(&self) -> Value {
        json!({"task_id": self.task_id, "agent": self.agent, "on_behalf_of": self.on_behalf_of})
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckRequest {
    action: String,
    resource: serde_json::Map<String, Value>,
    #[serde(default)]
    delegation: Option<Delegation>,
}

async fn check(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(request): Json<CheckRequest>,
) -> Result<Json<Value>, ApiError> {
    let decision = DecisionContext::load(&pool, &headers, &request.action).await?;
    decision.resolve(&request.resource)?;
    if let Some(delegation) = &request.delegation {
        delegation.validate(&decision.filter.subject)?;
    }
    let outcome = if decision.active {
        decision.filter.check(&request.resource)
    } else {
        Outcome::AccountInactive
    };
    let allowed = matches!(outcome, Outcome::Allowed);
    let version = decision.version;
    let policy_release = decision.policy_release;
    let target = resource_target(&request.resource, &request.action);
    let mut details = json!({"outcome": outcome});
    if let Some(delegation) = &request.delegation {
        details["delegation"] = delegation.details();
    }
    let (id, _) = decision
        .record(
            "decision.checked",
            &target,
            details,
            outcome.code(),
            !allowed,
        )
        .await?;
    Ok(Json(json!({
        "allowed": allowed, "reason": outcome, "decision_id": id,
        "policy_version": POLICY_VERSION, "policy_release": policy_release,
        "authorization_version": version
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilterRequest {
    action: String,
    #[serde(default)]
    delegation: Option<Delegation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceCheckRequest {
    action: String,
    resource: serde_json::Map<String, Value>,
}

async fn filter(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(request): Json<FilterRequest>,
) -> Result<Json<Value>, ApiError> {
    let decision = DecisionContext::load(&pool, &headers, &request.action).await?;
    if let Some(delegation) = &request.delegation {
        delegation.validate(&decision.filter.subject)?;
    }
    let version = decision.version;
    let policy_release = decision.policy_release;
    let active = decision.active;
    let execution = decision.execution_plan();
    let (id, filter) = decision
        .record(
            "decision.filtered",
            &request.action,
            json!({"account_active": active, "execution": execution["mode"]}),
            "filtered",
            false,
        )
        .await?;
    Ok(Json(json!({
        "action": request.action,
        "filter": filter,
        "execution": execution,
        "policy_version": POLICY_VERSION, "policy_release": policy_release,
        "authorization_version": version, "decision_id": id
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchRequest {
    action: String,
    resources: Vec<serde_json::Map<String, Value>>,
    #[serde(default)]
    delegation: Option<Delegation>,
}

/// A decision for the application's own service identity: no person is
/// involved, so only policy rules for the service or all subjects apply.
async fn service_check(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(request): Json<ServiceCheckRequest>,
) -> Result<Json<Value>, ApiError> {
    let credential = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| value.len() == 43)
        .ok_or(ApiError::Authentication)?;
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await?;
    let app_id: String =
        sqlx::query_scalar("SELECT id FROM application WHERE active AND credential_digest = $1")
            .bind(credential_digest(credential).as_ref())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(ApiError::Authentication)?;
    let granted: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM application_service_action
         WHERE application_id = $1 AND action = $2)",
    )
    .bind(&app_id)
    .bind(&request.action)
    .fetch_one(&mut *tx)
    .await?;
    if !granted {
        return Err(ApiError::Forbidden);
    }
    let manifest = application_manifest(&mut tx, &app_id)
        .await?
        .ok_or(ApiError::CapabilityNotPublished)?;
    if manifest.action(&request.action).is_none() {
        return Err(ApiError::UnsupportedAction);
    }
    manifest
        .validate_facts(&request.action, &request.resource)
        .map_err(|_| ApiError::InvalidFacts)?;
    for value in request.resource.values() {
        if let Some(text) = value.as_str() {
            check_text(text, 250).map_err(|_| ApiError::InvalidFacts)?;
        }
    }
    let version: i64 = sqlx::query_scalar("SELECT authorization_version FROM installation")
        .fetch_one(&mut *tx)
        .await?;
    let policy_release: i64 = sqlx::query_scalar(
        "SELECT coalesce((SELECT version FROM policy_publication WHERE application_id = $1), 0)",
    )
    .bind(&app_id)
    .fetch_one(&mut *tx)
    .await?;
    let rules = sqlx::query_as::<_, (String, PgJson<Condition>)>(
        "SELECT effect, scope FROM policy_rule
         WHERE application_id = $1 AND action = $2 AND state = 'published'
           AND subject_kind IN ('all', 'service')
         ORDER BY id",
    )
    .bind(&app_id)
    .bind(&request.action)
    .fetch_all(&mut *tx)
    .await?;
    let mut filter = ConditionFilter {
        subject: format!("service:{app_id}"),
        allow: Vec::new(),
        deny: Vec::new(),
    };
    for (effect, PgJson(scope)) in rules {
        if let Err(message) = manifest.validate_rule(&request.action, &scope) {
            eprintln!("service decision rule invalid for application {app_id}: {message}");
            return Err(ApiError::Unavailable);
        }
        match effect.as_str() {
            "allow" => filter.allow.push(scope),
            "deny" => filter.deny.push(scope),
            _ => return Err(ApiError::Unavailable),
        }
    }
    let outcome = filter.check(&request.resource);
    let allowed = matches!(outcome, Outcome::Allowed);
    let target = resource_target(&request.resource, &request.action);
    let decision_id = audit(
        &mut tx,
        &format!("service:{app_id}"),
        "decision.service_checked",
        &target,
        version,
        json!({"application_id": app_id, "action": request.action,
               "policy_version": POLICY_VERSION, "decision": {"outcome": outcome}}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "allowed": allowed, "reason": outcome, "decision_id": decision_id,
        "policy_version": POLICY_VERSION, "policy_release": policy_release,
        "authorization_version": version
    })))
}

async fn batch(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(request): Json<BatchRequest>,
) -> Result<Json<Value>, ApiError> {
    if request.resources.is_empty() {
        return Err(ApiError::InvalidFacts);
    }
    if request.resources.len() > BATCH_LIMIT {
        return Err(ApiError::BatchTooLarge);
    }
    let decision = DecisionContext::load(&pool, &headers, &request.action).await?;
    if let Some(delegation) = &request.delegation {
        delegation.validate(&decision.filter.subject)?;
    }
    let version = decision.version;
    let policy_release = decision.policy_release;
    let batch_id = uuid::Uuid::new_v4();
    let mut items: Vec<(String, Outcome)> = Vec::with_capacity(request.resources.len());
    for raw in &request.resources {
        decision.resolve(raw)?;
        let outcome = if decision.active {
            decision.filter.check(raw)
        } else {
            Outcome::AccountInactive
        };
        items.push((resource_target(raw, &request.action), outcome));
    }
    let ids = decision.record_batch(batch_id, &items).await?;
    let results = items
        .iter()
        .zip(ids)
        .map(|((id, outcome), decision_id)| {
            json!({
                "id": id, "allowed": matches!(outcome, Outcome::Allowed),
                "reason": outcome, "decision_id": decision_id
            })
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({
        "decision_id": batch_id, "results": results,
        "policy_version": POLICY_VERSION, "policy_release": policy_release,
        "authorization_version": version
    })))
}

async fn capability(
    State(pool): State<PgPool>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_text(&app_id, 100).map_err(|_| ApiError::InvalidFacts)?;
    let mut tx = pool.begin().await?;
    let actor = authenticate(&mut tx, &headers).await?;
    if actor.app_id != app_id || !actor.active {
        return Err(ApiError::Forbidden);
    }
    let published = sqlx::query_as::<_, (i64, Value, String)>(
        r#"SELECT version, manifest,
                  to_char(published_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
           FROM application_capability WHERE application_id = $1
           ORDER BY version DESC LIMIT 1"#,
    )
    .bind(&app_id)
    .fetch_optional(&mut *tx)
    .await?;
    let (version, manifest, published_at) = published.ok_or(ApiError::CapabilityNotPublished)?;
    let decision_id = audit(
        &mut tx,
        &format!("person:{}", actor.person_id),
        "decision.capability",
        &app_id,
        actor.version,
        json!({"application_id": app_id, "action": "capability.read",
               "policy_version": POLICY_VERSION, "capability_version": version}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "application_id": app_id, "version": version, "manifest": manifest,
        "published_at": published_at, "decision_id": decision_id,
        "policy_version": POLICY_VERSION, "authorization_version": actor.version
    })))
}

async fn menu(
    State(pool): State<PgPool>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    check_text(&app_id, 100).map_err(|_| ApiError::InvalidFacts)?;
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await?;
    let actor = authenticate(&mut tx, &headers).await?;
    if actor.app_id != app_id {
        return Err(ApiError::Forbidden);
    }
    let organization_id: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT organization_id FROM person WHERE id = $1")
            .bind(actor.person_id)
            .fetch_one(&mut *tx)
            .await?;
    let ancestors: Vec<uuid::Uuid> = match organization_id {
        Some(organization_id) => sqlx::query_scalar(
            "WITH RECURSIVE up AS (
                 SELECT id, parent_id FROM organization WHERE id = $1
                 UNION ALL SELECT o.id, o.parent_id FROM organization o JOIN up ON o.id = up.parent_id)
             SELECT id FROM up",
        )
        .bind(organization_id)
        .fetch_all(&mut *tx)
        .await?,
        None => Vec::new(),
    };
    let policy_release: i64 = sqlx::query_scalar(
        "SELECT coalesce((SELECT version FROM policy_publication WHERE application_id = $1), 0)",
    )
    .bind(&app_id)
    .fetch_one(&mut *tx)
    .await?;
    let capability_version: i64 = sqlx::query_scalar(
        "SELECT coalesce((SELECT max(version) FROM application_capability WHERE application_id = $1), 0)",
    )
    .bind(&app_id)
    .fetch_one(&mut *tx)
    .await?;
    let menu_version: i64 = sqlx::query_scalar(
        "SELECT coalesce((SELECT version FROM menu_publication WHERE application_id = $1), 0)",
    )
    .bind(&app_id)
    .fetch_one(&mut *tx)
    .await?;
    let group_rows = sqlx::query_as::<
        _,
        (
            String,
            Option<String>,
            String,
            String,
            String,
            Option<uuid::Uuid>,
            i32,
        ),
    >(
        "SELECT id, parent_id, label, page, visible_to, organization_id, position
         FROM menu_item WHERE application_id = $1 AND state = 'published'
         ORDER BY position, id",
    )
    .bind(&app_id)
    .fetch_all(&mut *tx)
    .await?;
    let manifest = application_manifest(&mut tx, &app_id)
        .await?
        .ok_or(ApiError::CapabilityNotPublished)?;
    let mut rows = group_rows;
    for item in &manifest.menu_items {
        rows.push((
            item.id.clone(),
            item.parent_id.clone(),
            item.label.clone(),
            item.page.clone(),
            item.visible_to.clone(),
            item.organization_id,
            item.position,
        ));
    }
    rows.sort_by(|left, right| left.6.cmp(&right.6).then_with(|| left.0.cmp(&right.0)));

    let visible: HashSet<&str> = rows
        .iter()
        .filter(|(_, _, _, _, visible_to, item_organization, _)| {
            actor.active
                && match (visible_to.as_str(), item_organization) {
                    ("all", _) => true,
                    ("organization", Some(organization)) => ancestors.contains(organization),
                    _ => false,
                }
        })
        .map(|(id, _, _, _, _, _, _)| id.as_str())
        .collect();
    // An entry is delivered only when its whole ancestor chain is visible.
    let mut included: HashSet<&str> = HashSet::new();
    loop {
        let before = included.len();
        for (id, parent_id, _, _, _, _, _) in &rows {
            if !visible.contains(id.as_str()) {
                continue;
            }
            let parent_included = match parent_id {
                None => true,
                Some(parent) => included.contains(parent.as_str()),
            };
            if parent_included {
                included.insert(id.as_str());
            }
        }
        if included.len() == before {
            break;
        }
    }
    let entries: Vec<(&str, Option<&str>, &str, &str)> = rows
        .iter()
        .filter(|(id, _, _, _, _, _, _)| included.contains(id.as_str()))
        .map(|(id, parent_id, label, page, _, _, _)| {
            (
                id.as_str(),
                parent_id.as_deref(),
                label.as_str(),
                page.as_str(),
            )
        })
        .collect();
    let tree = menu_branch(&entries, None);
    let decision_id = audit(
        &mut tx,
        &format!("person:{}", actor.person_id),
        "decision.menu",
        &app_id,
        actor.version,
        json!({"application_id": app_id, "action": "menu.read", "policy_version": POLICY_VERSION,
               "menu_version": menu_version, "capability_version": capability_version,
               "item_count": entries.len()}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "menu": tree, "menu_version": menu_version, "capability_version": capability_version,
        "decision_id": decision_id,
        "policy_version": POLICY_VERSION, "policy_release": policy_release,
        "authorization_version": actor.version
    })))
}

fn menu_branch(entries: &[(&str, Option<&str>, &str, &str)], parent: Option<&str>) -> Vec<Value> {
    entries
        .iter()
        .filter(|(_, parent_id, _, _)| *parent_id == parent)
        .map(|(id, _, label, page)| {
            json!({
                "id": id, "label": label, "page": page,
                "children": menu_branch(entries, Some(id))
            })
        })
        .collect()
}

struct DecisionContext<'a> {
    tx: Transaction<'a, Postgres>,
    app_id: String,
    action: String,
    person_id: uuid::Uuid,
    version: i64,
    policy_release: i64,
    active: bool,
    filter: ConditionFilter,
    manifest: Manifest,
    granularity: String,
}

fn predicate_op(predicate: &Predicate) -> &'static str {
    match predicate {
        Predicate::Eq { .. } => "eq",
        Predicate::In { .. } => "in",
        Predicate::EqSubject { .. } => "eq_subject",
    }
}

fn pushdown_supports(pushdown: Option<&PushdownCapability>, predicate: &Predicate) -> bool {
    let Some(pushdown) = pushdown else {
        return false;
    };
    let attribute = predicate.attribute();
    pushdown
        .attributes
        .iter()
        .any(|declared| declared == attribute)
        && pushdown.ops.iter().any(|op| op == predicate_op(predicate))
}

fn resource_target(facts: &serde_json::Map<String, Value>, action: &str) -> String {
    facts
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| action.to_owned())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Assertion {
    iss: String,
    aud: String,
    sub: String,
    iat: u64,
    exp: u64,
}

pub(crate) struct Actor {
    pub app_id: String,
    pub subject: String,
    pub person_id: uuid::Uuid,
    pub active: bool,
    pub version: i64,
}

pub(crate) async fn authenticate(
    tx: &mut Transaction<'_, Postgres>,
    headers: &HeaderMap,
) -> Result<Actor, ApiError> {
    let credential = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| v.len() == 43)
        .ok_or(ApiError::Authentication)?;
    let signed = headers
        .get("x-triad-identity")
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() <= 2048)
        .ok_or(ApiError::Authentication)?;
    let (payload, signature) = signed.split_once('.').ok_or(ApiError::Authentication)?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| ApiError::Authentication)?;

    let app_id: String =
        sqlx::query_scalar("SELECT id FROM application WHERE active AND credential_digest = $1")
            .bind(credential_digest(credential).as_ref())
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(ApiError::Authentication)?;
    let keys = sqlx::query_as::<_, (String, Vec<u8>)>(
        "SELECT issuer, public_key FROM application_signing_key
         WHERE application_id = $1
           AND (retired_at IS NULL OR retired_at > clock_timestamp())
         ORDER BY not_before DESC",
    )
    .bind(&app_id)
    .fetch_all(&mut **tx)
    .await?;
    let mut issuer = None;
    for (candidate_issuer, signing_key) in keys {
        if UnparsedPublicKey::new(&ED25519, signing_key)
            .verify(payload.as_bytes(), &signature)
            .is_ok()
        {
            issuer = Some(candidate_issuer);
            break;
        }
    }
    let issuer = issuer.ok_or(ApiError::Authentication)?;
    let claims: Assertion = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| ApiError::Authentication)?,
    )
    .map_err(|_| ApiError::Authentication)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ApiError::Unavailable)?
        .as_secs();
    if claims.iss != issuer
        || claims.aud != app_id
        || claims.iat > now
        || claims.exp <= now
        || claims.exp.saturating_sub(claims.iat) > ASSERTION_LIFETIME
        || check_text(&claims.sub, 250).is_err()
    {
        return Err(ApiError::Authentication);
    }

    let (person_id, active, version) = sqlx::query_as::<_, (uuid::Uuid, bool, i64)>(
        "SELECT p.id, p.active, i.authorization_version FROM identity_binding AS b
             JOIN person AS p ON p.id = b.person_id CROSS JOIN installation AS i
             WHERE b.application_id = $1 AND b.subject = $2",
    )
    .bind(&app_id)
    .bind(&claims.sub)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ApiError::Authentication)?;
    Ok(Actor {
        app_id,
        subject: claims.sub,
        person_id,
        active,
        version,
    })
}

impl<'a> DecisionContext<'a> {
    async fn load(pool: &'a PgPool, headers: &HeaderMap, action: &str) -> Result<Self, ApiError> {
        let mut tx = pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *tx)
            .await?;
        let Actor {
            app_id,
            subject,
            person_id,
            active,
            version,
        } = authenticate(&mut tx, headers).await?;
        let manifest = application_manifest(&mut tx, &app_id)
            .await?
            .ok_or(ApiError::CapabilityNotPublished)?;
        if manifest.action(action).is_none() {
            return Err(ApiError::UnsupportedAction);
        }
        let mut filter = ConditionFilter {
            subject,
            allow: Vec::new(),
            deny: Vec::new(),
        };
        let granularity: String = sqlx::query_scalar(
            "SELECT coalesce((SELECT granularity FROM audit_policy
             WHERE application_id = $1 AND action = $2), 'full')",
        )
        .bind(&app_id)
        .bind(action)
        .fetch_one(&mut *tx)
        .await?;
        let policy_release: i64 = sqlx::query_scalar(
            "SELECT coalesce((SELECT version FROM policy_publication WHERE application_id = $1), 0)",
        )
        .bind(&app_id)
        .fetch_one(&mut *tx)
        .await?;
        if active {
            let rules = sqlx::query_as::<_, (String, PgJson<Condition>)>(
                "SELECT effect, scope FROM action_grant
                 WHERE application_id = $1 AND person_id = $2 AND action = $3
                   AND (expires_at IS NULL OR expires_at > clock_timestamp())
                 ORDER BY id",
            )
            .bind(&app_id)
            .bind(person_id)
            .bind(action)
            .fetch_all(&mut *tx)
            .await?;
            for (effect, PgJson(scope)) in rules {
                if let Err(message) = manifest.validate_rule(action, &scope) {
                    eprintln!("decision rule invalid for application {app_id}: {message}");
                    return Err(ApiError::Unavailable);
                }
                match effect.as_str() {
                    "allow" => filter.allow.push(scope),
                    "deny" => filter.deny.push(scope),
                    _ => return Err(ApiError::Unavailable),
                }
            }
            // Published policy rules apply by subject scope, on top of direct grants.
            let organization_id: Option<uuid::Uuid> =
                sqlx::query_scalar("SELECT organization_id FROM person WHERE id = $1")
                    .bind(person_id)
                    .fetch_one(&mut *tx)
                    .await?;
            let policy = sqlx::query_as::<_, (String, PgJson<Condition>)>(
                "SELECT effect, scope FROM policy_rule
                 WHERE application_id = $1 AND action = $2 AND state = 'published'
                   AND (subject_kind = 'all'
                        OR (subject_kind = 'organization' AND organization_id IN (
                             WITH RECURSIVE up AS (
                                 SELECT id, parent_id FROM organization WHERE id = $3
                                 UNION ALL SELECT o.id, o.parent_id FROM organization o JOIN up ON o.id = up.parent_id)
                             SELECT id FROM up)))
                 ORDER BY id",
            )
            .bind(&app_id)
            .bind(action)
            .bind(organization_id)
            .fetch_all(&mut *tx)
            .await?;
            for (effect, PgJson(scope)) in policy {
                if let Err(message) = manifest.validate_rule(action, &scope) {
                    eprintln!("decision policy invalid for application {app_id}: {message}");
                    return Err(ApiError::Unavailable);
                }
                match effect.as_str() {
                    "allow" => filter.allow.push(scope),
                    "deny" => filter.deny.push(scope),
                    _ => return Err(ApiError::Unavailable),
                }
            }
            // Rules of the business roles granted to the person, directly or
            // through a group, within the granted organization scope and expiry.
            let role_rules = sqlx::query_as::<_, (String, PgJson<Condition>)>(
                "SELECT r.effect, r.scope
                 FROM business_role_rule r
                 JOIN role_grant g ON g.application_id = r.application_id AND g.role_id = r.role_id
                 LEFT JOIN member_group_person m ON m.group_id = g.group_id
                 WHERE r.application_id = $1 AND r.action = $2
                   AND (g.person_id = $3 OR m.person_id = $3)
                   AND (g.expires_at IS NULL OR g.expires_at > clock_timestamp())
                   AND (g.organization_id IS NULL OR g.organization_id IN (
                         WITH RECURSIVE up AS (
                             SELECT id, parent_id FROM organization WHERE id = $4
                             UNION ALL SELECT o.id, o.parent_id FROM organization o JOIN up ON o.id = up.parent_id)
                         SELECT id FROM up))
                 ORDER BY r.id",
            )
            .bind(&app_id)
            .bind(action)
            .bind(person_id)
            .bind(organization_id)
            .fetch_all(&mut *tx)
            .await?;
            for (effect, PgJson(scope)) in role_rules {
                if let Err(message) = manifest.validate_rule(action, &scope) {
                    eprintln!("decision role rule invalid for application {app_id}: {message}");
                    return Err(ApiError::Unavailable);
                }
                match effect.as_str() {
                    "allow" => filter.allow.push(scope),
                    "deny" => filter.deny.push(scope),
                    _ => return Err(ApiError::Unavailable),
                }
            }
        }
        Ok(Self {
            tx,
            app_id,
            action: action.to_owned(),
            person_id,
            version,
            policy_release,
            active,
            filter,
            manifest,
            granularity,
        })
    }

    /// Classifies how an application can execute the list authorization
    /// conditions. Pushdown is only a performance hint: when a condition is
    /// not pushdown-able the application evaluates candidate facts through
    /// `/v1/decisions/batch` and paginates/counts after authorization.
    fn execution_plan(&self) -> Value {
        let pushdown = self.manifest.pushdown_capability(&self.action);
        let supports = |condition: &Condition| {
            condition
                .all
                .iter()
                .all(|predicate| pushdown_supports(pushdown, predicate))
        };
        if self.filter.allow.iter().all(supports) && self.filter.deny.iter().all(supports) {
            return json!({
                "mode": "pushdown",
                "pushdown": {
                    "allow": &self.filter.allow,
                    "deny": &self.filter.deny,
                }
            });
        }
        let mut narrowed_allow = Vec::new();
        let mut can_narrow_allow = !self.filter.allow.is_empty();
        for condition in &self.filter.allow {
            let predicates: Vec<Predicate> = condition
                .all
                .iter()
                .filter(|predicate| pushdown_supports(pushdown, predicate))
                .cloned()
                .collect();
            if predicates.is_empty() {
                can_narrow_allow = false;
                break;
            }
            narrowed_allow.push(Condition { all: predicates });
        }
        let pushdown_deny: Vec<Condition> = self
            .filter
            .deny
            .iter()
            .filter(|condition| supports(condition))
            .cloned()
            .collect();
        if (can_narrow_allow && !narrowed_allow.is_empty()) || !pushdown_deny.is_empty() {
            return json!({
                "mode": "partial",
                "pushdown": {
                    "allow": if can_narrow_allow && !narrowed_allow.is_empty() {
                        serde_json::to_value(narrowed_allow).unwrap_or(Value::Null)
                    } else {
                        Value::Null
                    },
                    "deny": pushdown_deny,
                }
            });
        }
        json!({"mode": "candidate"})
    }

    /// The facts must match the resource type the application declared for the
    /// action; the rules for that action were loaded with the decision context.
    fn resolve(&self, facts: &serde_json::Map<String, Value>) -> Result<(), ApiError> {
        self.manifest
            .validate_facts(&self.action, facts)
            .map_err(|_| ApiError::InvalidFacts)?;
        for value in facts.values() {
            if let Some(text) = value.as_str() {
                check_text(text, 250).map_err(|_| ApiError::InvalidFacts)?;
            }
        }
        Ok(())
    }

    /// Records one decision according to the configured audit granularity. When
    /// persistence is required the event must be durable before the answer is
    /// returned, so an unavailable audit store closes the decision.
    async fn record(
        mut self,
        event: &str,
        target: &str,
        details: Value,
        outcome: &str,
        denied: bool,
    ) -> Result<(uuid::Uuid, ConditionFilter), ApiError> {
        let id = self
            .persist(event, target, details, outcome, denied, None)
            .await?;
        self.tx.commit().await?;
        Ok((id, self.filter))
    }

    async fn persist(
        &mut self,
        event: &str,
        target: &str,
        details: Value,
        outcome: &str,
        denied: bool,
        operation_id: Option<uuid::Uuid>,
    ) -> Result<uuid::Uuid, ApiError> {
        match self.granularity.as_str() {
            "summary" => {
                sqlx::query(
                    "INSERT INTO audit_summary (application_id, action, outcome, bucket, count)
                     VALUES ($1, $2, $3, date_trunc('hour', clock_timestamp()), 1)
                     ON CONFLICT (application_id, action, outcome, bucket)
                     DO UPDATE SET count = audit_summary.count + 1",
                )
                .bind(&self.app_id)
                .bind(&self.action)
                .bind(outcome)
                .execute(&mut *self.tx)
                .await?;
                Ok(uuid::Uuid::new_v4())
            }
            "denials" if !denied => Ok(uuid::Uuid::new_v4()),
            _ => {
                let mut record = json!({
                    "application_id": self.app_id,
                    "action": self.action,
                    "policy_version": POLICY_VERSION,
                    "decision": details,
                });
                if let Some(operation_id) = operation_id {
                    record["operation_id"] = json!(operation_id);
                }
                Ok(audit(
                    &mut self.tx,
                    &format!("person:{}", self.person_id),
                    event,
                    target,
                    self.version,
                    record,
                )
                .await?)
            }
        }
    }

    /// One record per resource, correlated by the batch id, committed as a whole.
    async fn record_batch(
        mut self,
        batch_id: uuid::Uuid,
        items: &[(String, Outcome)],
    ) -> Result<Vec<uuid::Uuid>, ApiError> {
        let mut ids = Vec::with_capacity(items.len());
        for (resource_id, outcome) in items {
            let id = self
                .persist(
                    "decision.checked",
                    resource_id,
                    json!({"outcome": outcome}),
                    outcome.code(),
                    !matches!(outcome, Outcome::Allowed),
                    Some(batch_id),
                )
                .await?;
            ids.push(id);
        }
        self.tx.commit().await?;
        Ok(ids)
    }
}

pub(crate) enum ApiError {
    Forbidden,
    Conflict,
    NotFound,
    Authentication,
    InvalidFacts,
    BatchTooLarge,
    UnsupportedAction,
    CapabilityNotPublished,
    Uninitialized,
    Unavailable,
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        if let Some(database) = error.as_database_error() {
            eprintln!("database request failed (SQLSTATE {:?})", database.code());
        } else {
            eprintln!("database request failed");
        }
        Self::Unavailable
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::Forbidden => (StatusCode::FORBIDDEN, "approval_forbidden"),
            Self::Conflict => (StatusCode::CONFLICT, "approval_conflict"),
            Self::NotFound => (StatusCode::NOT_FOUND, "approval_not_found"),
            Self::Authentication => (StatusCode::UNAUTHORIZED, "identity_invalid"),
            Self::InvalidFacts => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_resource_facts"),
            Self::BatchTooLarge => (StatusCode::UNPROCESSABLE_ENTITY, "batch_too_large"),
            Self::UnsupportedAction => (StatusCode::UNPROCESSABLE_ENTITY, "unsupported_action"),
            Self::CapabilityNotPublished => (StatusCode::CONFLICT, "capability_not_published"),
            Self::Uninitialized => (StatusCode::SERVICE_UNAVAILABLE, "not_initialized"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "decision_unavailable"),
        };
        (
            status,
            Json(json!({"code": code, "request_id": uuid::Uuid::new_v4()})),
        )
            .into_response()
    }
}
