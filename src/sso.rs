use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::post,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    api::no_store,
    store::{audit, check_text, credential_digest},
};

pub fn router(pool: PgPool) -> Router {
    Router::new()
        .route("/v1/apps/{app_id}/sso/exchange", post(exchange))
        .layer(DefaultBodyLimit::max(8192))
        .layer(middleware::map_response(no_store))
        .with_state(pool)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeRequest {
    code: String,
    redirect_uri: String,
}

enum SsoError {
    Unauthorized,
    Invalid,
    Unavailable,
}

impl From<sqlx::Error> for SsoError {
    fn from(error: sqlx::Error) -> Self {
        if let Some(database) = error.as_database_error() {
            eprintln!("sso exchange failed (SQLSTATE {:?})", database.code());
        }
        Self::Unavailable
    }
}

impl IntoResponse for SsoError {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "app_unauthorized"),
            Self::Invalid => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_code"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "sso_unavailable"),
        };
        (
            status,
            Json(json!({"code": code, "request_id": Uuid::new_v4()})),
        )
            .into_response()
    }
}

async fn authenticate_app(
    tx: &mut Transaction<'_, Postgres>,
    headers: &HeaderMap,
) -> Result<String, SsoError> {
    let credential = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| value.len() == 43)
        .ok_or(SsoError::Unauthorized)?;
    sqlx::query_scalar::<_, String>(
        "SELECT id FROM application WHERE active AND credential_digest = $1",
    )
    .bind(credential_digest(credential).as_ref())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(SsoError::Unauthorized)
}

async fn exchange(
    State(pool): State<PgPool>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<ExchangeRequest>,
) -> Result<Json<Value>, SsoError> {
    if request.code.len() != 43 || check_text(&request.redirect_uri, 250).is_err() {
        return Err(SsoError::Invalid);
    }
    let mut tx = pool.begin().await?;
    let authenticated = authenticate_app(&mut tx, &headers).await?;
    if authenticated != app_id {
        return Err(SsoError::Unauthorized);
    }
    let Some(person_id) = sqlx::query_scalar::<_, Uuid>(
        "UPDATE sso_code SET used_at = clock_timestamp()
         WHERE code_digest = $1 AND application_id = $2 AND redirect_uri = $3
           AND used_at IS NULL AND expires_at > clock_timestamp()
         RETURNING person_id",
    )
    .bind(credential_digest(&request.code).as_ref())
    .bind(&app_id)
    .bind(&request.redirect_uri)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Err(SsoError::Invalid);
    };
    let subject = format!("sso:{person_id}");
    let version: i64 = sqlx::query_scalar(
        "UPDATE installation SET authorization_version = authorization_version + 1
         RETURNING authorization_version",
    )
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO identity_binding (application_id, subject, person_id) VALUES ($1, $2, $3)
         ON CONFLICT (application_id, subject) DO NOTHING",
    )
    .bind(&app_id)
    .bind(&subject)
    .bind(person_id)
    .execute(&mut *tx)
    .await?;
    let (username, organization_id) = sqlx::query_as::<_, (String, Option<Uuid>)>(
        "SELECT username, organization_id FROM person WHERE id = $1 AND active",
    )
    .bind(person_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(SsoError::Invalid)?;
    audit(
        &mut tx,
        &format!("person:{person_id}"),
        "sso.exchanged",
        &app_id,
        version,
        json!({"application_id": app_id, "person_id": person_id, "subject": subject}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "subject": subject,
        "person_id": person_id,
        "username": username,
        "organization_id": organization_id,
        "authorization_version": version
    })))
}
