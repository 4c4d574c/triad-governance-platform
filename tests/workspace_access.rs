use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use triad_governance::{api, store};

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn workspace_list_and_detail_agree_after_revocation(pool: PgPool) {
    let setup = json!({
        "name": "Test Group", "mode": "strict", "system_admin": "sys",
        "security_admin": "security", "audit_admin": "audit",
        "recovery_contacts": ["recovery-1", "recovery-2"]
    });
    let mut duplicate = setup.clone();
    duplicate["audit_admin"] = json!("sys");
    assert!(
        store::bootstrap(&pool, serde_json::from_value(duplicate).unwrap())
            .await
            .is_err()
    );
    let (first, second) = tokio::join!(
        store::bootstrap(&pool, serde_json::from_value(setup.clone()).unwrap()),
        store::bootstrap(&pool, serde_json::from_value(setup).unwrap()),
    );
    assert_ne!(first.is_ok(), second.is_ok());

    let organization = apply(
        &pool,
        json!({"command": "create_organization", "name": "Engineering"}),
    )
    .await;
    let person = apply(&pool, json!({"command": "create_person", "username": "reader", "organization_id": organization["result"]["id"]})).await;
    let person = &person["result"]["id"];
    let keys = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(keys.as_ref()).unwrap();
    let app = apply(
        &pool,
        json!({
            "command": "register_app", "id": "courtier", "issuer": "courtier-backend",
            "signing_public_key": URL_SAFE_NO_PAD.encode(key.public_key())
        }),
    )
    .await;
    let credential = app["result"]["credential"].as_str().unwrap();
    publish_manifest(
        &pool,
        "courtier",
        &workspace_manifest(Some(pushdown_id_member())),
    )
    .await;
    apply(&pool, json!({"command": "bind_identity", "application_id": "courtier", "subject": "reader", "person_id": person})).await;
    let direct = apply(
        &pool,
        json!({
            "command": "create_grant", "action": "workspace.read", "application_id": "courtier", "person_id": person,
            "effect": "allow", "scope": {"all": [{"op": "eq", "attribute": "id", "value": "A"}]}
        }),
    )
    .await;
    apply(
        &pool,
        json!({
            "command": "create_grant", "action": "workspace.read", "application_id": "courtier", "person_id": person,
            "effect": "allow", "scope": {"all": [{"op": "eq", "attribute": "active_member", "value": true}]}
        }),
    )
    .await;
    apply(
        &pool,
        json!({
            "command": "create_grant", "action": "workspace.read", "application_id": "courtier", "person_id": person,
            "effect": "deny", "scope": {"all": [{"op": "eq", "attribute": "id", "value": "C"}]}
        }),
    )
    .await;

    let app = api::router(pool.clone());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signed = assertion(&key, "courtier", now, now + 60);
    let valid_filter = json!({"action": "workspace.read"});
    let wrong_audience = assertion(&key, "other-app", now, now + 60);
    let expired = assertion(&key, "courtier", now - 60, now);
    for invalid in [&wrong_audience, &expired, &format!("{signed}broken")] {
        let (status, _) = post(&app, "filter", credential, invalid, valid_filter.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, view) = post(&app, "filter", credential, &signed, valid_filter.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["execution"]["mode"], "pushdown");
    assert_eq!(
        listed_page(&pool, &view["filter"], 0).await,
        (2, Some("A".into()))
    );
    assert_eq!(
        listed_page(&pool, &view["filter"], 1).await,
        (2, Some("B".into()))
    );
    for (id, member, expected) in [("A", false, true), ("B", true, true), ("C", true, false)] {
        let (status, decision) = post(&app, "check", credential, &signed, facts(id, member)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(decision["allowed"], expected);
        assert_eq!(
            decision["authorization_version"],
            view["authorization_version"]
        );
        if id == "C" {
            assert_eq!(decision["reason"], "explicit_deny");
        }
    }

    let revoke = apply(
        &pool,
        json!({"command": "revoke_grant", "rule_id": direct["result"]["id"]}),
    )
    .await;
    let (_, after) = post(&app, "filter", credential, &signed, valid_filter.clone()).await;
    let (_, rejected) = post(&app, "check", credential, &signed, facts("A", false)).await;
    assert_eq!(
        after["authorization_version"],
        revoke["authorization_version"]
    );
    assert_eq!(
        rejected["authorization_version"],
        revoke["authorization_version"]
    );
    assert_eq!(rejected["allowed"], false);
    assert_eq!(
        listed_page(&pool, &after["filter"], 0).await,
        (1, Some("B".into()))
    );

    apply(
        &pool,
        json!({"command": "disable_person", "person_id": person}),
    )
    .await;
    let (_, account) = post(&app, "check", credential, &signed, facts("B", true)).await;
    assert_eq!(account["reason"], "account_inactive");
    let (_, after) = post(&app, "filter", credential, &signed, valid_filter.clone()).await;
    assert_eq!(listed_page(&pool, &after["filter"], 0).await, (0, None));
    let audits: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_event WHERE event_type LIKE 'decision.%'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audits, 8);

    // Simulate audit persistence being unavailable. The decision must fail closed.
    sqlx::query("ALTER TABLE audit_event RENAME TO unavailable_audit_event")
        .execute(&pool)
        .await
        .unwrap();
    let (status, result) = post(&app, "filter", credential, &signed, valid_filter).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(result["code"], "decision_unavailable");
}

async fn apply(pool: &PgPool, command: Value) -> Value {
    store::apply_command(pool, serde_json::from_value(command).unwrap())
        .await
        .unwrap()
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

async fn publish_manifest(pool: &PgPool, app_id: &str, manifest: &Value) {
    let publisher: uuid::Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'sys'")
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

fn pushdown_id_member() -> Value {
    json!({"attributes": ["id", "active_member"], "ops": ["eq"]})
}

fn assertion(key: &Ed25519KeyPair, app: &str, issued: u64, expires: u64) -> String {
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": "courtier-backend", "aud": app, "sub": "reader", "iat": issued, "exp": expires
        }))
        .unwrap(),
    );
    let signature = URL_SAFE_NO_PAD.encode(key.sign(payload.as_bytes()));
    format!("{payload}.{signature}")
}

fn facts(id: &str, member: bool) -> Value {
    json!({"action": "workspace.read", "resource": {
        "id": id, "organization_id": null, "owner_subject": "owner", "active_member": member, "active": true
    }})
}

async fn post(
    app: &Router,
    path: &str,
    credential: &str,
    signed: &str,
    input: Value,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(format!("/v1/decisions/{path}"))
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {credential}"))
                .header("x-triad-identity", signed)
                .body(Body::from(input.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 8192).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

async fn listed_page(pool: &PgPool, filter: &Value, offset: i64) -> (i64, Option<String>) {
    // A PostgreSQL consumer fixture with a denied row before the allowed rows in sort order.
    sqlx::query_as(
        "WITH workspace(id, active_member, display_order) AS (
             VALUES ('C', true, 1), ('A', false, 2), ('B', true, 3)
         ), visible AS (
             SELECT id, display_order FROM workspace
             WHERE EXISTS (SELECT FROM jsonb_array_elements($1->'allow') AS rule
                 WHERE (SELECT bool_and(CASE predicate->>'op'
                        WHEN 'eq' THEN CASE predicate->>'attribute'
                            WHEN 'id' THEN predicate->>'value' = id
                            WHEN 'active_member' THEN (predicate->>'value')::boolean = active_member
                            ELSE false END
                        ELSE false END)
                     FROM jsonb_array_elements(rule->'all') AS predicate))
             AND NOT EXISTS (SELECT FROM jsonb_array_elements($1->'deny') AS rule
                 WHERE (SELECT bool_and(CASE predicate->>'op'
                        WHEN 'eq' THEN CASE predicate->>'attribute'
                            WHEN 'id' THEN predicate->>'value' = id
                            WHEN 'active_member' THEN (predicate->>'value')::boolean = active_member
                            ELSE false END
                        ELSE false END)
                     FROM jsonb_array_elements(rule->'all') AS predicate))
         ) SELECT (SELECT count(*) FROM visible),
                   (SELECT id FROM visible ORDER BY display_order OFFSET $2 LIMIT 1)",
    )
    .bind(filter)
    .bind(offset)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn batch_decisions_share_one_snapshot_and_audit_each_item(pool: PgPool) {
    store::bootstrap(
        &pool,
        serde_json::from_value(json!({
            "name": "Batch Group", "mode": "strict", "system_admin": "sys",
            "security_admin": "security", "audit_admin": "audit",
            "recovery_contacts": ["recovery-1", "recovery-2"]
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let person = apply(
        &pool,
        json!({"command": "create_person", "username": "reader"}),
    )
    .await;
    let person = &person["result"]["id"];
    let keys = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(keys.as_ref()).unwrap();
    let registered = apply(
        &pool,
        json!({
            "command": "register_app", "id": "courtier", "issuer": "courtier-backend",
            "signing_public_key": URL_SAFE_NO_PAD.encode(key.public_key())
        }),
    )
    .await;
    let credential = registered["result"]["credential"].as_str().unwrap();
    publish_manifest(
        &pool,
        "courtier",
        &workspace_manifest(Some(pushdown_id_member())),
    )
    .await;
    apply(&pool, json!({"command": "bind_identity", "application_id": "courtier", "subject": "reader", "person_id": person})).await;
    apply(
        &pool,
        json!({
            "command": "create_grant", "action": "workspace.read", "application_id": "courtier", "person_id": person,
            "effect": "allow", "scope": {"all": [{"op": "eq", "attribute": "id", "value": "A"}]}
        }),
    )
    .await;
    apply(
        &pool,
        json!({
            "command": "create_grant", "action": "workspace.read", "application_id": "courtier", "person_id": person,
            "effect": "deny", "scope": {"all": [{"op": "eq", "attribute": "id", "value": "C"}]}
        }),
    )
    .await;

    let app = api::router(pool.clone());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signed = assertion(&key, "courtier", now, now + 60);
    let resource = |id: &str| json!({"id": id, "organization_id": null, "owner_subject": "owner", "active_member": false, "active": true});

    let (status, body) = post(
        &app,
        "batch",
        credential,
        &signed,
        json!({"action": "workspace.read", "resources": [resource("A"), resource("B"), resource("C")]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let results = body["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["id"], "A");
    assert_eq!(results[0]["allowed"], true);
    assert_eq!(results[1]["allowed"], false);
    assert_eq!(results[1]["reason"], "no_matching_allow");
    assert_eq!(results[2]["reason"], "explicit_deny");
    assert!(results.iter().all(|item| item["decision_id"].is_string()));

    let batch_id = body["decision_id"].as_str().unwrap();
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_event
         WHERE event_type = 'decision.checked' AND details->>'operation_id' = $1",
    )
    .bind(batch_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audited, 3);

    let (status, _) = post(
        &app,
        "batch",
        credential,
        &signed,
        json!({"action": "workspace.read", "resources": []}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let oversized: Vec<Value> = (0..101)
        .map(|index| resource(&format!("ws-{index}")))
        .collect();
    let (status, result) = post(
        &app,
        "batch",
        credential,
        &signed,
        json!({"action": "workspace.read", "resources": oversized}),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(result["code"], "batch_too_large");
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn expired_grants_stop_counting(pool: PgPool) {
    store::bootstrap(
        &pool,
        serde_json::from_value(json!({
            "name": "Expiry Group", "mode": "strict", "system_admin": "sys",
            "security_admin": "security", "audit_admin": "audit",
            "recovery_contacts": ["recovery-1", "recovery-2"]
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let person = apply(
        &pool,
        json!({"command": "create_person", "username": "reader"}),
    )
    .await;
    let person_id = person["result"]["id"].clone();
    let keys = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(keys.as_ref()).unwrap();
    let registered = apply(
        &pool,
        json!({
            "command": "register_app", "id": "courtier", "issuer": "courtier-backend",
            "signing_public_key": URL_SAFE_NO_PAD.encode(key.public_key())
        }),
    )
    .await;
    let credential = registered["result"]["credential"].as_str().unwrap();
    publish_manifest(
        &pool,
        "courtier",
        &workspace_manifest(Some(pushdown_id_member())),
    )
    .await;
    apply(&pool, json!({"command": "bind_identity", "application_id": "courtier", "subject": "reader", "person_id": person_id})).await;

    let expired = apply(
        &pool,
        json!({
            "command": "create_grant", "action": "workspace.read", "application_id": "courtier", "person_id": person_id,
            "effect": "allow", "scope": {"all": [{"op": "eq", "attribute": "id", "value": "A"}]},
            "expires_on": "2020-01-01"
        }),
    )
    .await;
    assert!(expired["result"]["id"].is_string());
    let valid = apply(
        &pool,
        json!({
            "command": "create_grant", "action": "workspace.read", "application_id": "courtier", "person_id": person_id,
            "effect": "allow", "scope": {"all": [{"op": "eq", "attribute": "id", "value": "B"}]},
            "expires_on": "2999-12-31"
        }),
    )
    .await;
    assert!(valid["result"]["id"].is_string());

    let app = api::router(pool.clone());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signed = assertion(&key, "courtier", now, now + 60);
    let (status, expired_decision) =
        post(&app, "check", credential, &signed, facts("A", false)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(expired_decision["allowed"], false);
    assert_eq!(expired_decision["reason"], "no_matching_allow");
    let (_, valid_decision) = post(&app, "check", credential, &signed, facts("B", false)).await;
    assert_eq!(valid_decision["allowed"], true);

    // The list filter only carries conditions that are still in force
    let (_, view) = post(
        &app,
        "filter",
        credential,
        &signed,
        json!({"action": "workspace.read"}),
    )
    .await;
    let allow = view["filter"]["allow"].as_array().unwrap();
    assert_eq!(allow.len(), 1);
    assert_eq!(allow[0]["all"][0]["value"], "B");

    let invalid = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "create_grant", "action": "workspace.read", "application_id": "courtier", "person_id": person_id,
            "effect": "allow", "scope": {"all": [{"op": "eq", "attribute": "id", "value": "C"}]},
            "expires_on": "2026-13-01"
        }))
        .unwrap(),
    )
    .await;
    assert!(invalid.is_err());
}

#[sqlx::test(migrations = "./migrations")]
#[ignore = "requires a disposable PostgreSQL server and DATABASE_URL with CREATEDB"]
async fn filter_execution_modes_and_missing_manifest(pool: PgPool) {
    store::bootstrap(
        &pool,
        serde_json::from_value(json!({
            "name": "Modes Group", "mode": "strict", "system_admin": "sys",
            "security_admin": "security", "audit_admin": "audit",
            "recovery_contacts": ["recovery-1", "recovery-2"]
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let person = apply(
        &pool,
        json!({"command": "create_person", "username": "reader"}),
    )
    .await;
    let person_id = person["result"]["id"].clone();
    let keys = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(keys.as_ref()).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signed = assertion(&key, "courtier", now, now + 60);

    // No manifest: decisions and rules are unavailable.
    let registered = apply(
        &pool,
        json!({
            "command": "register_app", "id": "courtier", "issuer": "courtier-backend",
            "signing_public_key": URL_SAFE_NO_PAD.encode(key.public_key())
        }),
    )
    .await;
    let credential = registered["result"]["credential"].as_str().unwrap();
    apply(&pool, json!({"command": "bind_identity", "application_id": "courtier", "subject": "reader", "person_id": person_id})).await;
    let app = api::router(pool.clone());
    let (status, body) = post(&app, "check", credential, &signed, facts("A", false)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "capability_not_published");
    let missing = store::apply_command(
        &pool,
        serde_json::from_value(json!({
            "command": "create_grant", "action": "workspace.read", "application_id": "courtier", "person_id": person_id, "effect": "allow",
            "scope": {"all": [{"op": "eq", "attribute": "id", "value": "A"}]}
        }))
        .unwrap(),
    )
    .await;
    assert!(missing.is_err());

    // A rule may reference an attribute that is not declared for pushdown:
    // pushdown only affects query execution, not rule storage.
    publish_manifest(
        &pool,
        "courtier",
        &workspace_manifest(Some(
            json!({"attributes": ["active_member"], "ops": ["eq"]}),
        )),
    )
    .await;
    apply(
        &pool,
        json!({
            "command": "create_grant", "action": "workspace.read", "application_id": "courtier", "person_id": person_id, "effect": "allow",
            "scope": {"all": [
                {"op": "eq", "attribute": "active_member", "value": true},
                {"op": "eq", "attribute": "id", "value": "A"}
            ]}
        }),
    )
    .await;
    let (status, view) = post(
        &app,
        "filter",
        credential,
        &signed,
        json!({"action": "workspace.read"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["execution"]["mode"], "partial");
    assert_eq!(
        view["execution"]["pushdown"]["allow"][0]["all"],
        json!([{"attribute": "active_member", "op": "eq", "value": true}])
    );
    assert_eq!(view["execution"]["pushdown"]["deny"], json!([]));

    // Full pushdown when every predicate is declared executable by the query.
    publish_manifest(
        &pool,
        "courtier",
        &workspace_manifest(Some(
            json!({"attributes": ["id", "active_member"], "ops": ["eq", "in"]}),
        )),
    )
    .await;
    let (_, view) = post(
        &app,
        "filter",
        credential,
        &signed,
        json!({"action": "workspace.read"}),
    )
    .await;
    assert_eq!(view["execution"]["mode"], "pushdown");
    assert_eq!(
        view["execution"]["pushdown"]["allow"],
        view["filter"]["allow"]
    );

    // Explicit deny that is not pushdown-able keeps partial mode with no safe deny prefilter.
    apply(
        &pool,
        json!({
            "command": "create_grant", "action": "workspace.read", "application_id": "courtier", "person_id": person_id, "effect": "deny",
            "scope": {"all": [{"op": "eq_subject", "attribute": "owner_subject"}]}
        }),
    )
    .await;
    let (_, view) = post(
        &app,
        "filter",
        credential,
        &signed,
        json!({"action": "workspace.read"}),
    )
    .await;
    assert_eq!(view["execution"]["mode"], "partial");
    assert_eq!(view["execution"]["pushdown"]["deny"], json!([]));

    // No pushdown declaration: candidate mode, candidates are evaluated by the platform.
    publish_manifest(&pool, "courtier", &workspace_manifest(None)).await;
    let (_, view) = post(
        &app,
        "filter",
        credential,
        &signed,
        json!({"action": "workspace.read"}),
    )
    .await;
    assert_eq!(view["execution"]["mode"], "candidate");
}
