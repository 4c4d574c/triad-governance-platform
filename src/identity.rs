use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::post,
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    api::no_store,
    store::{
        PasswordDigest, audit, check_slug, check_text, create_account_if_missing,
        credential_digest, insert_person, password_digest, password_length, person_is_protected,
    },
};

const SYNC_LIMIT: usize = 200;

pub fn router(pool: PgPool) -> Router {
    Router::new()
        .route("/v1/identity-sources/{source_id}/sync", post(sync))
        .layer(DefaultBodyLimit::max(65536))
        .layer(middleware::map_response(no_store))
        .with_state(pool)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncRequest {
    identities: Vec<IdentityInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityInput {
    subject: String,
    username: String,
    #[serde(default)]
    organization_id: Option<Uuid>,
    #[serde(default)]
    password: Option<String>,
}

async fn hash_passwords(
    identities: &[IdentityInput],
) -> Result<Vec<Option<PasswordDigest>>, SyncError> {
    let concurrency = std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(2)
        .clamp(1, 8);
    let passwords: Vec<Option<String>> = identities
        .iter()
        .map(|identity| identity.password.clone().filter(|value| !value.is_empty()))
        .collect();
    let mut stream = futures_util::stream::iter(passwords.into_iter().map(|password| async move {
        match password {
            None => Ok(None),
            Some(password) => tokio::task::spawn_blocking(move || password_digest(&password))
                .await
                .map_err(|_| SyncError::Unavailable)?
                .map(Some)
                .ok_or(SyncError::Unavailable),
        }
    }))
    .buffered(concurrency);
    let mut digests = Vec::with_capacity(identities.len());
    while let Some(result) = stream.next().await {
        digests.push(result?);
    }
    Ok(digests)
}

async fn provision_account(
    tx: &mut Transaction<'_, Postgres>,
    person_id: Uuid,
    digest: Option<&PasswordDigest>,
) -> Result<bool, sqlx::Error> {
    let Some(digest) = digest else {
        return Ok(false);
    };
    if person_is_protected(tx, person_id).await? {
        return Ok(false);
    }
    create_account_if_missing(tx, person_id, digest).await
}

enum SyncError {
    Unauthorized,
    Invalid,
    Conflict,
    Unavailable,
}

impl From<sqlx::Error> for SyncError {
    fn from(error: sqlx::Error) -> Self {
        if let Some(database) = error.as_database_error() {
            eprintln!("identity sync failed (SQLSTATE {:?})", database.code());
        }
        Self::Unavailable
    }
}

impl IntoResponse for SyncError {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "source_unauthorized"),
            Self::Invalid => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_identities"),
            Self::Conflict => (StatusCode::CONFLICT, "subject_conflict"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "sync_unavailable"),
        };
        (
            status,
            Json(json!({"code": code, "request_id": Uuid::new_v4()})),
        )
            .into_response()
    }
}

async fn sync(
    State(pool): State<PgPool>,
    Path(source_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<SyncRequest>,
) -> Result<Json<Value>, SyncError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| value.len() == 43)
        .ok_or(SyncError::Unauthorized)?;
    if request.identities.is_empty() || request.identities.len() > SYNC_LIMIT {
        return Err(SyncError::Invalid);
    }
    for identity in &request.identities {
        check_text(&identity.subject, 250).map_err(|_| SyncError::Invalid)?;
        check_slug(&identity.username).map_err(|_| SyncError::Invalid)?;
        if let Some(password) = identity.password.as_deref()
            && !password.is_empty()
            && !password_length(password)
        {
            return Err(SyncError::Invalid);
        }
    }
    let source_token = credential_digest(token);
    let source_active: Option<bool> = sqlx::query_scalar(
        "SELECT active FROM identity_source WHERE id = $1 AND token_digest = $2",
    )
    .bind(&source_id)
    .bind(source_token.as_ref())
    .fetch_optional(&pool)
    .await?;
    if source_active != Some(true) {
        return Err(SyncError::Unauthorized);
    }
    let digests = hash_passwords(&request.identities).await?;

    let mut tx = pool.begin().await?;
    let source_active: Option<bool> = sqlx::query_scalar(
        "SELECT active FROM identity_source WHERE id = $1 AND token_digest = $2",
    )
    .bind(&source_id)
    .bind(source_token.as_ref())
    .fetch_optional(&mut *tx)
    .await?;
    if source_active != Some(true) {
        return Err(SyncError::Unauthorized);
    }
    let version: i64 = sqlx::query_scalar(
        "UPDATE installation SET authorization_version = authorization_version + 1
         RETURNING authorization_version",
    )
    .fetch_one(&mut *tx)
    .await?;

    let (mut created, mut bound, mut unchanged, mut accounts_created) = (0, 0, 0, 0);
    for (identity, digest) in request.identities.iter().zip(digests.iter()) {
        let existing: Option<Uuid> = sqlx::query_scalar(
            "SELECT person_id FROM external_identity WHERE source_id = $1 AND subject = $2",
        )
        .bind(&source_id)
        .bind(&identity.subject)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(person_id) = existing {
            unchanged += 1;
            if provision_account(&mut tx, person_id, digest.as_ref()).await? {
                accounts_created += 1;
            }
            continue;
        }
        let person_id =
            match sqlx::query_scalar::<_, Uuid>("SELECT id FROM person WHERE username = $1")
                .bind(&identity.username)
                .fetch_optional(&mut *tx)
                .await?
            {
                Some(person_id) => {
                    bound += 1;
                    person_id
                }
                None => {
                    created += 1;
                    insert_person(&mut tx, &identity.username, identity.organization_id).await?
                }
            };
        let inserted = sqlx::query(
            "INSERT INTO external_identity (source_id, subject, person_id) VALUES ($1, $2, $3)
             ON CONFLICT DO NOTHING",
        )
        .bind(&source_id)
        .bind(&identity.subject)
        .bind(person_id)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 0 {
            return Err(SyncError::Conflict);
        }
        if provision_account(&mut tx, person_id, digest.as_ref()).await? {
            accounts_created += 1;
        }
    }
    audit(
        &mut tx,
        &format!("identity_source:{source_id}"),
        "identity.synced",
        &source_id,
        version,
        json!({"source_id": source_id, "created": created, "bound": bound, "unchanged": unchanged,
               "accounts_created": accounts_created}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "source_id": source_id, "created": created, "bound": bound, "unchanged": unchanged,
        "accounts_created": accounts_created,
        "authorization_version": version
    })))
}
