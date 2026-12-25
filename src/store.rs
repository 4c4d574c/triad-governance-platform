use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU32,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    digest, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    capability::{Manifest, ResourceTypeDecl},
    condition::Condition,
};

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

type CommandResult = Result<Value, Box<dyn std::error::Error>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootstrap {
    pub(crate) name: String,
    pub(crate) mode: Mode,
    pub(crate) system_admin: String,
    pub(crate) security_admin: String,
    pub(crate) audit_admin: String,
    pub(crate) recovery_contacts: [String; 2],
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mode {
    Strict,
    Relaxed,
}

pub async fn bootstrap(pool: &PgPool, input: Bootstrap) -> CommandResult {
    bootstrap_with_accounts(pool, input, HashMap::new()).await
}

pub(crate) struct PasswordDigest {
    pub salt: [u8; 16],
    pub hash: [u8; 32],
}

pub(crate) async fn bootstrap_with_accounts(
    pool: &PgPool,
    input: Bootstrap,
    accounts: HashMap<String, PasswordDigest>,
) -> CommandResult {
    check_text(&input.name, 160)?;
    let appointees = [
        ("system_admin", input.system_admin.as_str()),
        ("security_admin", &input.security_admin),
        ("audit_admin", &input.audit_admin),
    ];
    let administrators: HashSet<_> = appointees.iter().map(|(_, name)| *name).collect();
    if input.mode == Mode::Strict && administrators.len() != appointees.len() {
        return Err("strict mode requires three distinct appointees".into());
    }
    if input.recovery_contacts[0] == input.recovery_contacts[1] {
        return Err("two distinct recovery contacts are required".into());
    }
    let people: HashSet<_> = administrators
        .into_iter()
        .chain(input.recovery_contacts.iter().map(String::as_str))
        .collect();
    for username in &people {
        check_slug(username)?;
    }
    let mut tx = pool.begin().await?;
    let mode = match input.mode {
        Mode::Strict => "strict",
        Mode::Relaxed => "relaxed",
    };
    let initialized = sqlx::query(
        "INSERT INTO installation (name, governance_mode) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(&input.name)
    .bind(mode)
    .execute(&mut *tx)
    .await?;
    if initialized.rows_affected() == 0 {
        return Err("already initialized".into());
    }
    let mut person_ids = HashMap::new();
    for username in people {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO person (id, username) VALUES ($1, $2)")
            .bind(id)
            .bind(username)
            .execute(&mut *tx)
            .await?;
        person_ids.insert(username, id);
    }
    for (role, username) in appointees {
        sqlx::query("INSERT INTO appointment (id, role, person_id) VALUES ($1, $2, $3)")
            .bind(Uuid::new_v4())
            .bind(role)
            .bind(person_ids[username])
            .execute(&mut *tx)
            .await?;
    }
    for (username, password) in &accounts {
        sqlx::query("INSERT INTO console_account (person_id, password_salt, password_hash) VALUES ($1, $2, $3)")
            .bind(person_ids[username.as_str()]).bind(&password.salt[..]).bind(&password.hash[..])
            .execute(&mut *tx).await?;
    }
    let mut recovery_credentials = serde_json::Map::new();
    for username in &input.recovery_contacts {
        sqlx::query("INSERT INTO recovery_contact (person_id) VALUES ($1)")
            .bind(person_ids[username.as_str()])
            .execute(&mut *tx)
            .await?;
        let credential =
            issue_recovery_credential_in_tx(&mut tx, person_ids[username.as_str()]).await?;
        recovery_credentials.insert(username.clone(), Value::String(credential));
    }
    let actor = if accounts.is_empty() {
        database_operator(&mut tx).await?
    } else {
        "bootstrap_authority:console".to_owned()
    };
    audit(
        &mut tx,
        &actor,
        "installation.initialized",
        &input.name,
        1,
        json!({"mode": mode, "people": person_ids, "roles": appointees,
               "recovery_contacts": input.recovery_contacts}),
    )
    .await?;
    tx.commit().await?;
    Ok(json!({
        "authorization_version": 1,
        "people": person_ids,
        "recovery_credentials": Value::Object(recovery_credentials)
    }))
}

#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    CreateOrganization {
        name: String,
        parent_id: Option<Uuid>,
    },
    CreatePerson {
        username: String,
        organization_id: Option<Uuid>,
    },
    DisablePerson {
        person_id: Uuid,
    },
    RegisterApp {
        id: String,
        issuer: String,
        signing_public_key: String,
    },
    DisableApp {
        id: String,
    },
    BindIdentity {
        application_id: String,
        subject: String,
        person_id: Uuid,
    },
    CreateGrant {
        application_id: String,
        person_id: Uuid,
        action: String,
        effect: Effect,
        scope: Condition,
        #[serde(default)]
        expires_on: Option<String>,
    },
    RevokeGrant {
        rule_id: Uuid,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Allow,
    Deny,
}

pub(crate) enum DisableOutcome {
    NotFound,
    AlreadyDisabled { pending: bool },
    Changed { pending: bool },
}

#[derive(Debug)]
pub(crate) enum DeactivateError {
    Database(sqlx::Error),
    AppointmentHeld,
    RecoveryContactHeld,
}

impl From<sqlx::Error> for DeactivateError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

impl std::fmt::Display for DeactivateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(error) => write!(formatter, "{error}"),
            Self::AppointmentHeld => {
                write!(formatter, "person still holds a three-admin appointment")
            }
            Self::RecoveryContactHeld => {
                write!(formatter, "person is a recovery contact")
            }
        }
    }
}

impl std::error::Error for DeactivateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            Self::AppointmentHeld | Self::RecoveryContactHeld => None,
        }
    }
}

pub(crate) enum RuleError {
    InvalidScope,
    InvalidExpiry,
    ApplicationNotFound,
    ApplicationInactive,
    ActionNotRegistered,
    PersonNotFound,
    PersonInactive,
    LimitReached,
    AlreadyExists,
    Database(sqlx::Error),
}

pub(crate) struct RuleConflict {
    pub source: &'static str,
    pub id: String,
    pub action: String,
    pub message: &'static str,
}

/// Existing rules must remain evaluable under a newly published manifest. A
/// manifest that drops an action or attribute used by an existing rule would
/// otherwise let an approved deny become unreachable.
pub(crate) async fn validate_app_rules(
    tx: &mut Transaction<'_, Postgres>,
    application_id: &str,
    manifest: &Manifest,
) -> Result<Vec<RuleConflict>, sqlx::Error> {
    let mut conflicts = Vec::new();
    let check = |source: &'static str,
                 id: String,
                 action: String,
                 scope: Value,
                 conflicts: &mut Vec<RuleConflict>| {
        let Ok(condition) = serde_json::from_value::<Condition>(scope) else {
            conflicts.push(RuleConflict {
                source,
                id,
                action,
                message: "规则条件不是有效 JSON",
            });
            return;
        };
        if let Err(message) = manifest.validate_rule(&action, &condition) {
            conflicts.push(RuleConflict {
                source,
                id,
                action,
                message,
            });
        }
    };

    let direct = sqlx::query_as::<_, (String, String, Value)>(
        "SELECT id::text, action, scope FROM action_grant WHERE application_id = $1",
    )
    .bind(application_id)
    .fetch_all(&mut **tx)
    .await?;
    for (id, action, scope) in direct {
        check("直接授权", id, action, scope, &mut conflicts);
    }

    let policy = sqlx::query_as::<_, (String, String, Value)>(
        "SELECT id, action, scope FROM policy_rule WHERE application_id = $1",
    )
    .bind(application_id)
    .fetch_all(&mut **tx)
    .await?;
    for (id, action, scope) in policy {
        check("策略规则", id, action, scope, &mut conflicts);
    }

    let role = sqlx::query_as::<_, (String, String, Value)>(
        "SELECT id::text, action, scope FROM business_role_rule WHERE application_id = $1",
    )
    .bind(application_id)
    .fetch_all(&mut **tx)
    .await?;
    for (id, action, scope) in role {
        check("角色规则", id, action, scope, &mut conflicts);
    }

    let pending = sqlx::query_as::<_, (String, String, Value)>(
        "SELECT operation_id::text, grant_action, scope FROM governance_approval
         WHERE application_id = $1 AND status = 'pending'",
    )
    .bind(application_id)
    .fetch_all(&mut **tx)
    .await?;
    for (id, action, scope) in pending {
        check("待审授权", id, action, scope, &mut conflicts);
    }

    Ok(conflicts)
}

impl From<sqlx::Error> for RuleError {
    fn from(error: sqlx::Error) -> Self {
        if error
            .as_database_error()
            .is_some_and(|db| db.is_unique_violation())
        {
            Self::AlreadyExists
        } else {
            Self::Database(error)
        }
    }
}

pub(crate) struct RevokedRule {
    pub application_id: String,
    pub person_id: Uuid,
    pub action: String,
    pub effect: String,
    pub scope: Value,
    pub operation_id: Option<Uuid>,
}

pub(crate) async fn insert_organization(
    tx: &mut Transaction<'_, Postgres>,
    name: &str,
    parent_id: Option<Uuid>,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO organization (id, parent_id, name) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(parent_id)
        .bind(name)
        .execute(&mut **tx)
        .await?;
    Ok(id)
}

pub(crate) async fn disable_person_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    person_id: Uuid,
) -> Result<DisableOutcome, DeactivateError> {
    let holds_appointment: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM appointment WHERE person_id = $1)")
            .bind(person_id)
            .fetch_one(&mut **tx)
            .await?;
    if holds_appointment {
        return Err(DeactivateError::AppointmentHeld);
    }
    let is_recovery_contact: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM recovery_contact WHERE person_id = $1)")
            .bind(person_id)
            .fetch_one(&mut **tx)
            .await?;
    if is_recovery_contact {
        return Err(DeactivateError::RecoveryContactHeld);
    }
    let busy: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM managed_operation WHERE status = 'executing' AND requester_id = $1)",
    )
    .bind(person_id)
    .fetch_one(&mut **tx)
    .await?;
    let affected = sqlx::query(
        "UPDATE person SET active = false, revocation_pending = $2 WHERE id = $1 AND active",
    )
    .bind(person_id)
    .bind(busy)
    .execute(&mut **tx)
    .await?;
    if affected.rows_affected() == 0 {
        let Some((pending, active)) = sqlx::query_as::<_, (bool, bool)>(
            "SELECT revocation_pending, active FROM person WHERE id = $1",
        )
        .bind(person_id)
        .fetch_optional(&mut **tx)
        .await?
        else {
            return Ok(DisableOutcome::NotFound);
        };
        if active {
            return Err(DeactivateError::Database(sqlx::Error::Protocol(
                "person state changed while disabling".into(),
            )));
        }
        let pending = pending || busy;
        if busy {
            sqlx::query("UPDATE person SET revocation_pending = true WHERE id = $1")
                .bind(person_id)
                .execute(&mut **tx)
                .await?;
            sqlx::query(
                "UPDATE managed_operation SET cancel_requested = true, cancel_reason = '发起人已停用'
                 WHERE status = 'executing' AND requester_id = $1 AND NOT cancel_requested",
            )
            .bind(person_id)
            .execute(&mut **tx)
            .await?;
        }
        sqlx::query("DELETE FROM console_session WHERE person_id = $1")
            .bind(person_id)
            .execute(&mut **tx)
            .await?;
        sqlx::query("DELETE FROM person_session WHERE person_id = $1")
            .bind(person_id)
            .execute(&mut **tx)
            .await?;
        sqlx::query(
            "UPDATE recovery_credential SET used_at = clock_timestamp()
             WHERE person_id = $1 AND used_at IS NULL",
        )
        .bind(person_id)
        .execute(&mut **tx)
        .await?;
        return Ok(DisableOutcome::AlreadyDisabled { pending });
    }
    if busy {
        sqlx::query(
            "UPDATE managed_operation SET cancel_requested = true, cancel_reason = '发起人已停用'
             WHERE status = 'executing' AND requester_id = $1 AND NOT cancel_requested",
        )
        .bind(person_id)
        .execute(&mut **tx)
        .await?;
    }
    sqlx::query("DELETE FROM console_session WHERE person_id = $1")
        .bind(person_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM person_session WHERE person_id = $1")
        .bind(person_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "UPDATE recovery_credential SET used_at = clock_timestamp()
         WHERE person_id = $1 AND used_at IS NULL",
    )
    .bind(person_id)
    .execute(&mut **tx)
    .await?;
    Ok(DisableOutcome::Changed { pending: busy })
}

pub(crate) async fn register_app_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
    issuer: &str,
    key: &[u8],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut random = [0u8; 32];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| "secure random generator unavailable")?;
    let credential = URL_SAFE_NO_PAD.encode(random);
    sqlx::query("INSERT INTO application (id, issuer, signing_public_key, credential_digest) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(issuer)
        .bind(key)
        .bind(credential_digest(&credential).as_ref())
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO application_signing_key (application_id, public_key, issuer)
         VALUES ($1, $2, $3)",
    )
    .bind(id)
    .bind(key)
    .bind(issuer)
    .execute(&mut **tx)
    .await?;
    Ok(credential)
}

/// Issues a one-time recovery credential for a recovery contact; only the
/// digest is stored and the plaintext is returned once.
pub(crate) async fn issue_recovery_credential_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    person_id: Uuid,
) -> Result<String, sqlx::Error> {
    let mut random = [0u8; 32];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| sqlx::Error::Protocol("secure random generator unavailable".into()))?;
    let credential = URL_SAFE_NO_PAD.encode(random);
    sqlx::query(
        "INSERT INTO recovery_credential (person_id, digest) VALUES ($1, $2)
         ON CONFLICT (person_id) DO UPDATE SET digest = EXCLUDED.digest,
             issued_at = clock_timestamp(), used_at = NULL",
    )
    .bind(person_id)
    .bind(credential_digest(&credential).as_ref())
    .execute(&mut **tx)
    .await?;
    Ok(credential)
}

/// Issues a fresh application credential; the previous one stops working at once.
pub(crate) async fn rotate_credential_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
) -> Result<String, sqlx::Error> {
    let mut random = [0u8; 32];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| sqlx::Error::Protocol("secure random generator unavailable".into()))?;
    let credential = URL_SAFE_NO_PAD.encode(random);
    sqlx::query("UPDATE application SET credential_digest = $2 WHERE id = $1")
        .bind(id)
        .bind(credential_digest(&credential).as_ref())
        .execute(&mut **tx)
        .await?;
    Ok(credential)
}

pub(crate) fn decode_ed25519_public_key(raw: &str) -> Result<Vec<u8>, &'static str> {
    let key = URL_SAFE_NO_PAD
        .decode(raw.trim())
        .map_err(|_| "expected a raw 32-byte Ed25519 public key")?;
    if key.len() != 32 {
        return Err("expected a raw 32-byte Ed25519 public key");
    }
    Ok(key)
}

pub(crate) async fn disable_app_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: &str,
) -> Result<DisableOutcome, sqlx::Error> {
    let busy: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM managed_operation WHERE application_id = $1 AND status = 'executing')",
    )
    .bind(id)
    .fetch_one(&mut **tx)
    .await?;
    let affected = sqlx::query(
        "UPDATE application SET active = false, revocation_pending = $2 WHERE id = $1 AND active",
    )
    .bind(id)
    .bind(busy)
    .execute(&mut **tx)
    .await?;
    if affected.rows_affected() == 0 {
        let Some(pending) = sqlx::query_scalar::<_, bool>(
            "SELECT revocation_pending FROM application WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        else {
            return Ok(DisableOutcome::NotFound);
        };
        return Ok(DisableOutcome::AlreadyDisabled { pending });
    }
    if busy {
        sqlx::query(
            "UPDATE managed_operation SET cancel_requested = true, cancel_reason = '应用已停用'
             WHERE application_id = $1 AND status = 'executing' AND NOT cancel_requested",
        )
        .bind(id)
        .execute(&mut **tx)
        .await?;
    }
    Ok(DisableOutcome::Changed { pending: busy })
}

/// The published manifest an application is judged by. Applications have no
/// implicit built-in manifest: decisions and rule storage require a published
/// capability manifest.
pub(crate) async fn application_manifest(
    tx: &mut Transaction<'_, Postgres>,
    application_id: &str,
) -> Result<Option<Manifest>, sqlx::Error> {
    let raw: Option<Value> = sqlx::query_scalar(
        "SELECT manifest FROM application_capability
         WHERE application_id = $1 ORDER BY version DESC LIMIT 1",
    )
    .bind(application_id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(raw.and_then(|value| serde_json::from_value(value).ok()))
}

pub(crate) fn action_resource<'a>(
    manifest: &'a Manifest,
    action: &str,
) -> Option<&'a ResourceTypeDecl> {
    manifest
        .action(action)
        .and_then(|decl| manifest.resource_type(&decl.resource_type))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_grant_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    application_id: &str,
    person_id: Uuid,
    action: &str,
    effect: &str,
    scope: &Condition,
    expires_on: Option<&str>,
    require_active: bool,
) -> Result<Uuid, RuleError> {
    if expires_on.is_some_and(|value| !is_iso_date(value)) {
        return Err(RuleError::InvalidExpiry);
    }
    let Some(app_active) =
        sqlx::query_scalar::<_, bool>("SELECT active FROM application WHERE id = $1")
            .bind(application_id)
            .fetch_optional(&mut **tx)
            .await?
    else {
        return Err(RuleError::ApplicationNotFound);
    };
    if require_active && !app_active {
        return Err(RuleError::ApplicationInactive);
    }
    let manifest = application_manifest(tx, application_id)
        .await?
        .ok_or(RuleError::ActionNotRegistered)?;
    let Some(resource) = action_resource(&manifest, action) else {
        return Err(RuleError::ActionNotRegistered);
    };
    if scope.validate(resource).is_err() {
        return Err(RuleError::InvalidScope);
    }
    let Some(person_active) =
        sqlx::query_scalar::<_, bool>("SELECT active FROM person WHERE id = $1")
            .bind(person_id)
            .fetch_optional(&mut **tx)
            .await?
    else {
        return Err(RuleError::PersonNotFound);
    };
    if require_active && !person_active {
        return Err(RuleError::PersonInactive);
    }
    let scope_value = serde_json::to_value(scope).map_err(|_| RuleError::InvalidScope)?;
    let duplicate: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM action_grant
         WHERE application_id = $1 AND person_id = $2 AND action = $3 AND effect = $4 AND scope = $5)",
    )
    .bind(application_id)
    .bind(person_id)
    .bind(action)
    .bind(effect)
    .bind(&scope_value)
    .fetch_one(&mut **tx)
    .await?;
    if duplicate {
        return Err(RuleError::AlreadyExists);
    }
    let existing = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM action_grant
         WHERE application_id = $1 AND person_id = $2 AND action = $3",
    )
    .bind(application_id)
    .bind(person_id)
    .bind(action)
    .fetch_one(&mut **tx)
    .await?;
    if existing >= 256 {
        return Err(RuleError::LimitReached);
    }
    let rule_id = Uuid::new_v4();
    sqlx::query("INSERT INTO action_grant (id, application_id, person_id, action, effect, scope, expires_at)
        VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $7::text IS NULL THEN NULL ELSE ($7 || 'T23:59:59Z')::timestamptz END)")
        .bind(rule_id)
        .bind(application_id)
        .bind(person_id)
        .bind(action)
        .bind(effect)
        .bind(scope_value)
        .bind(expires_on)
        .execute(&mut **tx)
        .await?;
    Ok(rule_id)
}

pub(crate) async fn revoke_grant_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    rule_id: Uuid,
    version: i64,
    revoker: Option<(Uuid, &str)>,
) -> Result<Option<RevokedRule>, sqlx::Error> {
    let Some((application_id, person_id, action, effect, scope)) =
        sqlx::query_as::<_, (String, Uuid, String, String, Value)>(
            "DELETE FROM action_grant WHERE id = $1 RETURNING application_id, person_id, action, effect, scope",
        )
        .bind(rule_id)
        .fetch_optional(&mut **tx)
        .await?
    else {
        return Ok(None);
    };
    let (revoked_by, revoked_role) = match revoker {
        Some((person, role)) => (Some(person), Some(role)),
        None => (None, None),
    };
    let operation_id = sqlx::query_scalar::<_, Uuid>(
        "UPDATE governance_approval
         SET status = 'revoked', revoked_at = clock_timestamp(), revoked_by = $2, revoked_role = $3, revoked_auth_version = $4
         WHERE rule_id = $1 AND status = 'applied'
         RETURNING operation_id",
    )
    .bind(rule_id)
    .bind(revoked_by)
    .bind(revoked_role)
    .bind(version)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(Some(RevokedRule {
        application_id,
        person_id,
        action,
        effect,
        scope,
        operation_id,
    }))
}

pub async fn apply_command(pool: &PgPool, command: Command) -> CommandResult {
    let mut tx = pool.begin().await?;
    // ponytail: one write lock for the initial single-group installation. Partition revisions if measured write contention warrants it.
    let version = sqlx::query_scalar::<_, i64>("UPDATE installation SET authorization_version = authorization_version + 1 RETURNING authorization_version")
        .fetch_optional(&mut *tx).await?.ok_or("initialize the installation first")?;
    let (event, target, details, result) = match command {
        Command::CreateOrganization { name, parent_id } => {
            check_text(&name, 160)?;
            let id = insert_organization(&mut tx, &name, parent_id).await?;
            (
                "organization.created",
                id.to_string(),
                json!({"parent_id": parent_id}),
                json!({"id": id}),
            )
        }
        Command::CreatePerson {
            username,
            organization_id,
        } => {
            check_slug(&username)?;
            let id = insert_person(&mut tx, &username, organization_id).await?;
            (
                "person.created",
                id.to_string(),
                json!({"organization_id": organization_id}),
                json!({"id": id}),
            )
        }
        Command::DisablePerson { person_id } => {
            match disable_person_in_tx(&mut tx, person_id).await? {
                DisableOutcome::NotFound => return Err("person not found".into()),
                DisableOutcome::AlreadyDisabled { pending } => {
                    tx.rollback().await?;
                    return Ok(
                        json!({"authorization_version": version - 1, "result": {"id": person_id,
                            "status": if pending { "revocation_pending" } else { "disabled" }
                        }}),
                    );
                }
                DisableOutcome::Changed { pending } => (
                    if pending {
                        "person.revocation_pending"
                    } else {
                        "person.disabled"
                    },
                    person_id.to_string(),
                    json!({}),
                    json!({"id": person_id, "status": if pending { "revocation_pending" } else { "disabled" }}),
                ),
            }
        }
        Command::RegisterApp {
            id,
            issuer,
            signing_public_key,
        } => {
            check_slug(&id)?;
            check_text(&issuer, 250)?;
            let key = decode_ed25519_public_key(&signing_public_key)?;
            let credential = register_app_in_tx(&mut tx, &id, &issuer, &key).await?;
            (
                "application.registered",
                id.clone(),
                json!({"issuer": issuer}),
                json!({"id": id, "credential": credential}),
            )
        }
        Command::DisableApp { id } => match disable_app_in_tx(&mut tx, &id).await? {
            DisableOutcome::NotFound => return Err("application not found".into()),
            DisableOutcome::AlreadyDisabled { pending } => {
                tx.rollback().await?;
                return Ok(
                    json!({"authorization_version": version - 1, "result": {"id": id,
                        "status": if pending { "revocation_pending" } else { "disabled" }
                    }}),
                );
            }
            DisableOutcome::Changed { pending } => (
                if pending {
                    "application.revocation_pending"
                } else {
                    "application.disabled"
                },
                id.clone(),
                json!({}),
                json!({"id": id, "status": if pending { "revocation_pending" } else { "disabled" }}),
            ),
        },
        Command::BindIdentity {
            application_id,
            subject,
            person_id,
        } => {
            check_text(&subject, 250)?;
            sqlx::query("INSERT INTO identity_binding (application_id, subject, person_id) VALUES ($1, $2, $3)")
                .bind(&application_id).bind(&subject).bind(person_id).execute(&mut *tx).await?;
            (
                "identity.bound",
                person_id.to_string(),
                json!({"application_id": application_id, "subject": subject}),
                json!({"person_id": person_id}),
            )
        }
        Command::CreateGrant {
            application_id,
            person_id,
            action,
            effect,
            scope,
            expires_on,
        } => {
            let effect = match effect {
                Effect::Allow => "allow",
                Effect::Deny => "deny",
            };
            check_text(&action, 100)?;
            let rule_id = create_grant_in_tx(
                &mut tx,
                &application_id,
                person_id,
                &action,
                effect,
                &scope,
                expires_on.as_deref(),
                false,
            )
            .await
            .map_err(|error| -> Box<dyn std::error::Error> {
                match error {
                    RuleError::InvalidScope => {
                        "condition does not match the resource attributes declared by the application".into()
                    }
                    RuleError::InvalidExpiry => "expires_on must be a calendar date in YYYY-MM-DD form".into(),
                    RuleError::ApplicationNotFound => "application not found".into(),
                    RuleError::ApplicationInactive => "application is inactive".into(),
                    RuleError::ActionNotRegistered => {
                        "the application capability manifest has not registered this action".into()
                    }
                    RuleError::PersonNotFound => "person not found".into(),
                    RuleError::PersonInactive => "person is inactive".into(),
                    RuleError::LimitReached => "grant limit reached for person and application".into(),
                    RuleError::AlreadyExists => "grant already exists".into(),
                    RuleError::Database(db) => db.into(),
                }
            })?;
            (
                "grant.created",
                rule_id.to_string(),
                json!({"application_id": application_id, "person_id": person_id, "action": action, "effect": effect, "scope": scope}),
                json!({"id": rule_id}),
            )
        }
        Command::RevokeGrant { rule_id } => {
            let Some(revoked) = revoke_grant_in_tx(&mut tx, rule_id, version, None).await? else {
                return Err("grant not found".into());
            };
            let mut details = json!({
                "application_id": revoked.application_id,
                "person_id": revoked.person_id,
                "action": revoked.action,
                "effect": revoked.effect,
                "scope": revoked.scope,
            });
            if let Some(operation_id) = revoked.operation_id {
                details["operation_id"] = json!(operation_id);
            }
            (
                "grant.revoked",
                rule_id.to_string(),
                details,
                json!({"id": rule_id}),
            )
        }
    };
    let actor = database_operator(&mut tx).await?;
    audit(&mut tx, &actor, event, &target, version, details).await?;
    tx.commit().await?;
    Ok(json!({"authorization_version": version, "result": result}))
}

async fn database_operator(tx: &mut Transaction<'_, Postgres>) -> Result<String, sqlx::Error> {
    sqlx::query_scalar("SELECT 'database:' || current_user")
        .fetch_one(&mut **tx)
        .await
}

pub(crate) async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    actor: &str,
    event: &str,
    target: &str,
    version: i64,
    details: Value,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO audit_event (id, actor, event_type, target, authorization_version, details) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(id).bind(actor).bind(event).bind(target).bind(version).bind(details).execute(&mut **tx).await?;
    Ok(id)
}

async fn audit_digest_in_tx(tx: &mut Transaction<'_, Postgres>) -> Result<Value, sqlx::Error> {
    use futures_util::TryStreamExt;
    let mut rows = sqlx::query_as::<_, (Uuid, String, String, String, String, i64, Value)>(
        "SELECT id, to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US'),
                actor, event_type, target, authorization_version, details
         FROM audit_event ORDER BY occurred_at, id",
    )
    .fetch(&mut **tx);
    let mut hasher = digest::Context::new(&digest::SHA256);
    let mut events = 0usize;
    while let Some((id, occurred_at, actor, event_type, target, version, details)) =
        rows.try_next().await?
    {
        let mut line = json!({
            "id": id, "occurred_at": occurred_at, "actor": actor, "event_type": event_type,
            "target": target, "authorization_version": version, "details": details
        })
        .to_string();
        line.push('\n');
        hasher.update(line.as_bytes());
        events += 1;
    }
    let digest = hasher.finish();
    Ok(json!({
        "events": events,
        "digest": URL_SAFE_NO_PAD.encode(digest.as_ref())
    }))
}

/// A stable digest over the stored audit trail, used to verify a restore.
pub async fn audit_digest(pool: &PgPool) -> Result<Value, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let value = audit_digest_in_tx(&mut tx).await?;
    tx.commit().await?;
    Ok(value)
}

/// Back up the database and compute the audit digest from the same snapshot.
/// pg_dump is run with an exported snapshot so concurrent writes cannot make
/// the digest disagree with the dump.
pub async fn backup(
    pool: &PgPool,
    database_url: &str,
    output_directory: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    std::fs::create_dir_all(output_directory)?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let dump_path = format!("{output_directory}/triad-{stamp}.dump");
    let digest_path = format!("{output_directory}/triad-{stamp}.digest.json");
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let snapshot: String = sqlx::query_scalar("SELECT pg_export_snapshot()")
        .fetch_one(&mut *tx)
        .await?;
    let status = std::process::Command::new("pg_dump")
        .arg("--format=custom")
        .arg(format!("--snapshot={snapshot}"))
        .arg("--file")
        .arg(&dump_path)
        .arg(database_url)
        .status()?;
    if !status.success() {
        return Err(format!("pg_dump failed with status {status}").into());
    }
    let digest = audit_digest_in_tx(&mut tx).await?;
    std::fs::write(&digest_path, serde_json::to_vec(&digest)?)?;
    tx.commit().await?;
    Ok(json!({
        "dump": dump_path,
        "digest_file": digest_path,
        "events": digest["events"],
        "digest": digest["digest"]
    }))
}

/// Removes audit events older than the configured retention; zero keeps audit
/// events. Expired one-time SSO codes and abandoned recovery requests are
/// cleared regardless of the audit retention setting.
pub async fn prune_audit(pool: &PgPool) -> Result<Value, sqlx::Error> {
    let days: i32 = sqlx::query_scalar("SELECT audit_retention_days FROM installation")
        .fetch_one(pool)
        .await?;
    let mut removed_events = 0u64;
    let mut removed_summaries = 0u64;
    if days > 0 {
        loop {
            let removed = sqlx::query(
                "DELETE FROM audit_event WHERE ctid IN (
                     SELECT ctid FROM audit_event
                     WHERE occurred_at < clock_timestamp() - ($1 || ' days')::interval
                     LIMIT 10000)",
            )
            .bind(days)
            .execute(pool)
            .await?;
            removed_events += removed.rows_affected();
            if removed.rows_affected() == 0 {
                break;
            }
        }
        loop {
            let removed = sqlx::query(
                "DELETE FROM audit_summary WHERE ctid IN (
                     SELECT ctid FROM audit_summary
                     WHERE bucket < clock_timestamp() - ($1 || ' days')::interval
                     LIMIT 10000)",
            )
            .bind(days)
            .execute(pool)
            .await?;
            removed_summaries += removed.rows_affected();
            if removed.rows_affected() == 0 {
                break;
            }
        }
    }
    let removed_codes = sqlx::query(
        "DELETE FROM sso_code
         WHERE expires_at < clock_timestamp() - interval '1 day'
            OR used_at < clock_timestamp() - interval '1 day'",
    )
    .execute(pool)
    .await?
    .rows_affected();
    let removed_recovery = sqlx::query(
        "DELETE FROM recovery_request
         WHERE status = 'pending' AND expires_at < clock_timestamp() - interval '30 days'",
    )
    .execute(pool)
    .await?
    .rows_affected();
    Ok(json!({
        "removed": removed_events,
        "audit_summary_removed": removed_summaries,
        "sso_codes_removed": removed_codes,
        "recovery_requests_removed": removed_recovery,
        "retention_days": days
    }))
}

pub(crate) fn credential_digest(credential: &str) -> digest::Digest {
    digest::digest(&digest::SHA256, credential.as_bytes())
}

pub(crate) fn check_text(value: &str, max: usize) -> Result<(), &'static str> {
    if value.is_empty()
        || value.chars().count() > max
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err("invalid text value");
    }
    Ok(())
}

pub(crate) async fn insert_person(
    tx: &mut Transaction<'_, Postgres>,
    username: &str,
    organization_id: Option<Uuid>,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO person (id, username, organization_id) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(username)
        .bind(organization_id)
        .execute(&mut **tx)
        .await?;
    Ok(id)
}

/// A calendar date in `YYYY-MM-DD` form, used for grant expiry.
pub(crate) fn is_iso_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let Ok(year) = value[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = value[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = value[8..10].parse::<u32>() else {
        return false;
    };
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (2000..=9999).contains(&year) && (1..=max_day).contains(&day)
}

pub(crate) fn check_slug(value: &str) -> Result<(), &'static str> {
    check_text(value, 100)?;
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_.".contains(&byte))
    {
        return Err(
            "identifier must use lowercase ASCII letters, digits, hyphens, underscores or periods",
        );
    }
    Ok(())
}

pub(crate) const PASSWORD_ITERATIONS: u32 = 600_000;

pub(crate) fn password_length(value: &str) -> bool {
    (12..=128).contains(&value.chars().count())
}

pub(crate) fn password_digest(password: &str) -> Option<PasswordDigest> {
    let mut salt = [0u8; 16];
    SystemRandom::new().fill(&mut salt).ok()?;
    let mut hash = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PASSWORD_ITERATIONS)?,
        &salt,
        password.as_bytes(),
        &mut hash,
    );
    Some(PasswordDigest { salt, hash })
}

pub(crate) async fn create_account_if_missing(
    tx: &mut Transaction<'_, Postgres>,
    person_id: Uuid,
    digest: &PasswordDigest,
) -> Result<bool, sqlx::Error> {
    let inserted = sqlx::query(
        "INSERT INTO console_account
             (person_id, password_salt, password_hash, must_change_password)
         VALUES ($1, $2, $3, true)
         ON CONFLICT (person_id) DO NOTHING",
    )
    .bind(person_id)
    .bind(&digest.salt[..])
    .bind(&digest.hash[..])
    .execute(&mut **tx)
    .await?;
    Ok(inserted.rows_affected() == 1)
}

pub(crate) async fn set_account_password(
    tx: &mut Transaction<'_, Postgres>,
    person_id: Uuid,
    digest: &PasswordDigest,
) -> Result<bool, sqlx::Error> {
    let created = !sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT FROM console_account WHERE person_id = $1)",
    )
    .bind(person_id)
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO console_account
             (person_id, password_salt, password_hash, must_change_password)
         VALUES ($1, $2, $3, true)
         ON CONFLICT (person_id) DO UPDATE SET
             password_salt = EXCLUDED.password_salt,
             password_hash = EXCLUDED.password_hash,
             must_change_password = true,
             attempts = 0,
             attempt_minute = NULL,
             mfa_failed_attempts = 0,
             mfa_locked_until = NULL",
    )
    .bind(person_id)
    .bind(&digest.salt[..])
    .bind(&digest.hash[..])
    .execute(&mut **tx)
    .await?;
    Ok(created)
}

pub(crate) async fn person_is_protected(
    tx: &mut Transaction<'_, Postgres>,
    person_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM appointment WHERE person_id = $1)
             OR EXISTS (SELECT FROM recovery_contact WHERE person_id = $1)",
    )
    .bind(person_id)
    .fetch_one(&mut **tx)
    .await
}
