use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::HeaderMap,
    middleware,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    api::{ApiError, authenticate, no_store},
    store::{application_manifest, audit, check_text},
};

/// The application-side execution protocol: an application asks for a managed
/// change, a group reviewer approves it, and the application claims the
/// execution authorization, commits its own transaction and posts a receipt.
pub fn router(pool: PgPool) -> Router {
    Router::new()
        .route("/v1/operations", post(create))
        .route("/v1/operations/{operation_id}", get(query))
        .route("/v1/operations/{operation_id}/claim", post(claim))
        .route("/v1/operations/{operation_id}/receipt", post(receipt))
        .route("/v1/operations/{operation_id}/withdraw", post(withdraw))
        .layer(DefaultBodyLimit::max(16384))
        .layer(middleware::map_response(no_store))
        .with_state(pool)
}

const COLUMNS: &str = "operation_id, application_id, action, target, summary,
    expected_resource_version, reason, requester_id, status, decision_reason,
    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS created_at,
    to_char(decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS decided_at,
    to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS expires_at,
    to_char(claimed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS claimed_at,
    receipt, to_char(receipt_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS receipt_at,
    execution_error, cancel_requested, cancel_reason";

#[derive(sqlx::FromRow)]
struct Operation {
    operation_id: Uuid,
    application_id: String,
    action: String,
    target: String,
    summary: Value,
    expected_resource_version: Option<String>,
    reason: String,
    requester_id: Uuid,
    status: String,
    decision_reason: String,
    created_at: String,
    decided_at: Option<String>,
    expires_at: Option<String>,
    claimed_at: Option<String>,
    receipt: Option<Value>,
    receipt_at: Option<String>,
    execution_error: String,
    cancel_requested: bool,
    cancel_reason: String,
}

impl Operation {
    fn view(&self, authorization_version: i64) -> Value {
        json!({
            "operation_id": self.operation_id,
            "application_id": self.application_id,
            "action": self.action,
            "target": self.target,
            "summary": self.summary,
            "expected_resource_version": self.expected_resource_version,
            "reason": self.reason,
            "status": self.status,
            "decision_reason": self.decision_reason,
            "created_at": self.created_at,
            "decided_at": self.decided_at,
            "expires_at": self.expires_at,
            "claimed_at": self.claimed_at,
            "receipt": self.receipt,
            "receipt_at": self.receipt_at,
            "execution_error": self.execution_error,
            "cancel_requested": self.cancel_requested,
            "cancel_reason": self.cancel_reason,
            "authorization_version": authorization_version,
        })
    }
}

async fn load(
    tx: &mut Transaction<'_, Postgres>,
    operation_id: Uuid,
) -> Result<Operation, ApiError> {
    let row = sqlx::query_as::<_, Operation>(&format!(
        "SELECT {COLUMNS} FROM managed_operation WHERE operation_id = $1"
    ))
    .bind(operation_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ApiError::NotFound)?;
    Ok(row)
}

fn owned(operation: &Operation, app_id: &str) -> Result<(), ApiError> {
    if operation.application_id != app_id {
        return Err(ApiError::Forbidden);
    }
    Ok(())
}

fn empty_object() -> Value {
    json!({})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    action: String,
    target: String,
    #[serde(default = "empty_object")]
    summary: Value,
    #[serde(default)]
    expected_resource_version: Option<String>,
    idempotency_key: String,
    #[serde(default)]
    reason: String,
}

async fn create(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Json(request): Json<CreateRequest>,
) -> Result<Json<Value>, ApiError> {
    check_text(&request.action, 100).map_err(|_| ApiError::InvalidFacts)?;
    check_text(&request.target, 250).map_err(|_| ApiError::InvalidFacts)?;
    check_text(&request.idempotency_key, 100).map_err(|_| ApiError::InvalidFacts)?;
    let reason = request.reason.trim();
    if reason.chars().count() > 500 || reason.chars().any(char::is_control) {
        return Err(ApiError::InvalidFacts);
    }
    if !request.summary.is_object() {
        return Err(ApiError::InvalidFacts);
    }
    if let Some(version) = &request.expected_resource_version {
        check_text(version, 100).map_err(|_| ApiError::InvalidFacts)?;
    }

    let mut tx = pool.begin().await?;
    let actor = authenticate(&mut tx, &headers).await?;
    if !actor.active {
        return Err(ApiError::Forbidden);
    }
    let manifest = application_manifest(&mut tx, &actor.app_id)
        .await?
        .ok_or(ApiError::CapabilityNotPublished)?;
    if manifest.action(&request.action).is_none() {
        return Err(ApiError::UnsupportedAction);
    }

    if let Some(existing) = sqlx::query_scalar::<_, Uuid>(
        "SELECT operation_id FROM managed_operation
         WHERE application_id = $1 AND idempotency_key = $2",
    )
    .bind(&actor.app_id)
    .bind(&request.idempotency_key)
    .fetch_optional(&mut *tx)
    .await?
    {
        let operation = load(&mut tx, existing).await?;
        let same = operation.requester_id == actor.person_id
            && operation.action == request.action
            && operation.target == request.target
            && operation.summary == request.summary
            && operation.expected_resource_version == request.expected_resource_version;
        if !same {
            return Err(ApiError::Conflict);
        }
        return Ok(Json(operation.view(actor.version)));
    }

    let operation_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO managed_operation (
            operation_id, application_id, idempotency_key, action, target, summary,
            expected_resource_version, reason, requester_id, requester_role, status,
            submitted_auth_version
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'application', 'pending', $10)",
    )
    .bind(operation_id)
    .bind(&actor.app_id)
    .bind(&request.idempotency_key)
    .bind(&request.action)
    .bind(&request.target)
    .bind(&request.summary)
    .bind(&request.expected_resource_version)
    .bind(reason)
    .bind(actor.person_id)
    .bind(actor.version)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        &format!("person:{}", actor.person_id),
        "operation.submitted",
        &operation_id.to_string(),
        actor.version,
        json!({
            "operation_id": operation_id,
            "application_id": actor.app_id,
            "action": request.action,
            "target": request.target,
            "idempotency_key": request.idempotency_key,
        }),
    )
    .await?;
    let operation = load(&mut tx, operation_id).await?;
    tx.commit().await?;
    Ok(Json(operation.view(actor.version)))
}

async fn query(
    State(pool): State<PgPool>,
    Path(operation_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let mut tx = pool.begin().await?;
    let actor = authenticate(&mut tx, &headers).await?;
    let operation = load(&mut tx, operation_id).await?;
    owned(&operation, &actor.app_id)?;
    if operation.requester_id != actor.person_id {
        return Err(ApiError::Forbidden);
    }
    tx.commit().await?;
    Ok(Json(operation.view(actor.version)))
}

async fn claim(
    State(pool): State<PgPool>,
    Path(operation_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let mut tx = pool.begin().await?;
    let actor = authenticate(&mut tx, &headers).await?;
    let operation = load(&mut tx, operation_id).await?;
    owned(&operation, &actor.app_id)?;
    if operation.status == "executing" {
        if operation.requester_id != actor.person_id {
            return Err(ApiError::Forbidden);
        }
        tx.commit().await?;
        return Ok(Json(operation.view(actor.version)));
    }
    if operation.cancel_requested
        || operation.status != "approved"
        || operation.requester_id != actor.person_id
        || !actor.active
    {
        return Err(ApiError::Conflict);
    }
    let updated = sqlx::query(
        "UPDATE managed_operation SET status = 'executing', claimed_at = clock_timestamp()
         WHERE operation_id = $1 AND status = 'approved' AND requester_id = $2
           AND NOT cancel_requested
           AND (expires_at IS NULL OR expires_at > clock_timestamp())",
    )
    .bind(operation_id)
    .bind(actor.person_id)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        let latest = load(&mut tx, operation_id).await?;
        if latest.status == "executing" && latest.requester_id == actor.person_id {
            tx.commit().await?;
            return Ok(Json(latest.view(actor.version)));
        }
        return Err(ApiError::Conflict);
    }
    audit(
        &mut tx,
        &format!("person:{}", actor.person_id),
        "operation.claimed",
        &operation_id.to_string(),
        actor.version,
        json!({"operation_id": operation_id, "application_id": actor.app_id, "action": operation.action}),
    )
    .await?;
    let operation = load(&mut tx, operation_id).await?;
    tx.commit().await?;
    Ok(Json(operation.view(actor.version)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptRequest {
    status: String,
    #[serde(default)]
    result: Value,
    #[serde(default)]
    resource_version: Option<String>,
    #[serde(default)]
    error: String,
}

async fn receipt(
    State(pool): State<PgPool>,
    Path(operation_id): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<ReceiptRequest>,
) -> Result<Json<Value>, ApiError> {
    if !matches!(request.status.as_str(), "applied" | "failed") {
        return Err(ApiError::InvalidFacts);
    }
    if request.error.chars().count() > 500 {
        return Err(ApiError::InvalidFacts);
    }
    let mut tx = pool.begin().await?;
    let actor = authenticate(&mut tx, &headers).await?;
    let operation = load(&mut tx, operation_id).await?;
    owned(&operation, &actor.app_id)?;
    if operation.requester_id != actor.person_id {
        return Err(ApiError::Forbidden);
    }

    if matches!(operation.status.as_str(), "applied" | "failed") {
        let stored = operation.receipt.clone().unwrap_or(Value::Null);
        let same = stored.get("status").and_then(Value::as_str) == Some(request.status.as_str())
            && stored.get("result") == Some(&request.result)
            && stored.get("resource_version") == Some(&json!(request.resource_version));
        if !same {
            return Err(ApiError::Conflict);
        }
        tx.commit().await?;
        return Ok(Json(operation.view(actor.version)));
    }
    if operation.status != "executing" {
        return Err(ApiError::Conflict);
    }
    let receipt = json!({
        "status": request.status,
        "result": request.result,
        "resource_version": request.resource_version,
    });
    let updated = sqlx::query(
        "UPDATE managed_operation
         SET status = $2, receipt = $3, receipt_at = clock_timestamp(), execution_error = $4,
             executed_auth_version = (SELECT authorization_version FROM installation)
         WHERE operation_id = $1 AND status = 'executing' AND requester_id = $5
         RETURNING operation_id",
    )
    .bind(operation_id)
    .bind(&request.status)
    .bind(&receipt)
    .bind(request.error.trim())
    .bind(actor.person_id)
    .fetch_optional(&mut *tx)
    .await?;
    if updated.is_none() {
        let latest = load(&mut tx, operation_id).await?;
        let stored = latest.receipt.clone().unwrap_or(Value::Null);
        let same = matches!(latest.status.as_str(), "applied" | "failed")
            && stored.get("status").and_then(Value::as_str) == Some(request.status.as_str())
            && stored.get("result") == Some(&request.result)
            && stored.get("resource_version") == Some(&json!(request.resource_version));
        if same {
            tx.commit().await?;
            return Ok(Json(latest.view(actor.version)));
        }
        return Err(ApiError::Conflict);
    }
    audit(
        &mut tx,
        &format!("person:{}", actor.person_id),
        "operation.receipt",
        &operation_id.to_string(),
        actor.version,
        json!({
            "operation_id": operation_id,
            "application_id": actor.app_id,
            "action": operation.action,
            "outcome": request.status,
            "resource_version": request.resource_version,
        }),
    )
    .await?;
    complete_revocations(
        &mut tx,
        &actor.app_id,
        operation.requester_id,
        operation_id,
        actor.version,
    )
    .await?;
    let operation = load(&mut tx, operation_id).await?;
    tx.commit().await?;
    Ok(Json(operation.view(actor.version)))
}

/// Once no in-flight work remains for a disabled person or application, the
/// pending revocation is complete.
async fn complete_revocations(
    tx: &mut Transaction<'_, Postgres>,
    app_id: &str,
    person_id: Uuid,
    operation_id: Uuid,
    version: i64,
) -> Result<(), ApiError> {
    let people: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE person SET revocation_pending = false
         WHERE id = $1 AND revocation_pending
           AND NOT EXISTS (SELECT FROM managed_operation
                           WHERE status = 'executing' AND requester_id = $1)
         RETURNING id",
    )
    .bind(person_id)
    .fetch_all(&mut **tx)
    .await?;
    for person in people {
        audit(
            tx,
            "system:operation_receipt",
            "person.disabled",
            &person.to_string(),
            version,
            json!({"operation_id": operation_id}),
        )
        .await?;
    }
    let application = sqlx::query(
        "UPDATE application SET revocation_pending = false
         WHERE id = $1 AND revocation_pending
           AND NOT EXISTS (SELECT FROM managed_operation
                           WHERE application_id = $1 AND status = 'executing')",
    )
    .bind(app_id)
    .execute(&mut **tx)
    .await?;
    if application.rows_affected() == 1 {
        audit(
            tx,
            "system:operation_receipt",
            "application.disabled",
            app_id,
            version,
            json!({"operation_id": operation_id}),
        )
        .await?;
    }
    Ok(())
}

async fn withdraw(
    State(pool): State<PgPool>,
    Path(operation_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let mut tx = pool.begin().await?;
    let actor = authenticate(&mut tx, &headers).await?;
    let operation = load(&mut tx, operation_id).await?;
    owned(&operation, &actor.app_id)?;
    if operation.requester_id != actor.person_id || !actor.active {
        return Err(ApiError::Forbidden);
    }
    if !matches!(operation.status.as_str(), "pending" | "approved") {
        return Err(ApiError::Conflict);
    }
    let updated = sqlx::query(
        "UPDATE managed_operation SET status = 'withdrawn', decided_at = clock_timestamp()
         WHERE operation_id = $1 AND requester_id = $2 AND status IN ('pending', 'approved')
         RETURNING operation_id",
    )
    .bind(operation_id)
    .bind(actor.person_id)
    .fetch_optional(&mut *tx)
    .await?;
    if updated.is_none() {
        return Err(ApiError::Conflict);
    }
    audit(
        &mut tx,
        &format!("person:{}", actor.person_id),
        "operation.withdrawn",
        &operation_id.to_string(),
        actor.version,
        json!({"operation_id": operation_id, "application_id": actor.app_id}),
    )
    .await?;
    let operation = load(&mut tx, operation_id).await?;
    tx.commit().await?;
    Ok(Json(operation.view(actor.version)))
}
