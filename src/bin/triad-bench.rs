//! Load and failover probe for the decision API.
//!
//! Creates a throwaway database, initialises the platform, starts one or more
//! server instances and drives `/v1/decisions/check` at a fixed arrival rate.
//! With `--kill-after` it terminates one instance mid-run to measure the
//! failover window, then stops every instance to confirm access fails closed.
use std::{
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use triad_governance::store::{self, Command as StoreCommand, Effect};
use uuid::Uuid;

struct Args {
    rate: u64,
    duration: u64,
    instances: u64,
    kill_after: Option<u64>,
    steps: u64,
}

fn args() -> Args {
    let mut parsed = Args {
        rate: 200,
        duration: 10,
        instances: 1,
        kill_after: None,
        steps: 1,
    };
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut index = 0;
    while index < raw.len() {
        let value = raw.get(index + 1).and_then(|value| value.parse().ok());
        match raw[index].as_str() {
            "--rate" => parsed.rate = value.unwrap_or(parsed.rate),
            "--duration" => parsed.duration = value.unwrap_or(parsed.duration),
            "--instances" => parsed.instances = value.unwrap_or(parsed.instances),
            "--kill-after" => parsed.kill_after = value,
            "--steps" => parsed.steps = value.unwrap_or(parsed.steps).max(1),
            _ => {}
        }
        index += 2;
    }
    parsed
}

fn server_binary() -> String {
    std::env::var("TRIAD_BENCH_SERVER")
        .unwrap_or_else(|_| "target/release/triad-governance".to_owned())
}

fn replace_database(url: &str, database: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => match rest.rsplit_once('/') {
            Some((prefix, _)) => format!("{scheme}://{prefix}/{database}"),
            None => format!("{scheme}://{rest}/{database}"),
        },
        None => format!("{url}/{database}"),
    }
}

async fn run_cli(
    server: &str,
    url: &str,
    command: &str,
    input: Option<Value>,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    let mut child = Command::new(server)
        .arg(command)
        .env("TRIAD_DATABASE_URL", url)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(input) = input {
        child
            .stdin
            .as_mut()
            .ok_or("stdin unavailable")?
            .write_all(input.to_string().as_bytes())?;
    }
    drop(child.stdin.take());
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(format!(
            "{command} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(())
}

fn assertion(keypair: &Ed25519KeyPair) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": "bench-issuer", "aud": "bench-app", "sub": "reader",
            "iat": now, "exp": now + 60
        }))
        .unwrap(),
    );
    let signature = URL_SAFE_NO_PAD.encode(keypair.sign(payload.as_bytes()));
    format!("{payload}.{signature}")
}

async fn run_phase(
    client: reqwest::Client,
    endpoints: Arc<Vec<String>>,
    keypair: Arc<Ed25519KeyPair>,
    credential: Arc<String>,
    rate: u64,
    duration: Duration,
) -> Value {
    let latencies = Arc::new(tokio::sync::Mutex::new(Vec::<u64>::new()));
    let ok = Arc::new(AtomicU64::new(0));
    let recovered = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let workers = (rate / 10).clamp(8, 128);
    let per_worker = (rate / workers).max(1);
    let interval = Duration::from_micros(1_000_000 / per_worker);
    let started = Instant::now();
    let mut handles = Vec::new();
    for worker in 0..workers {
        let client = client.clone();
        let endpoints = endpoints.clone();
        let keypair = keypair.clone();
        let credential = credential.clone();
        let latencies = latencies.clone();
        let ok = ok.clone();
        let recovered = recovered.clone();
        let failed = failed.clone();
        handles.push(tokio::spawn(async move {
            let mut next = Instant::now() + interval * worker as u32;
            while started.elapsed() < duration {
                let now = Instant::now();
                if next > now {
                    tokio::time::sleep(next - now).await;
                }
                next += interval;
                let first = (worker as usize) % endpoints.len();
                let sent = Instant::now();
                let mut succeeded = false;
                let mut retried = false;
                for attempt in 0..endpoints.len().min(2) {
                    let endpoint = &endpoints[(first + attempt) % endpoints.len()];
                    let response = client
                        .post(format!("{endpoint}/v1/decisions/check"))
                        .header("authorization", format!("Bearer {}", credential.as_str()))
                        .header("x-triad-identity", assertion(&keypair))
                        .json(&json!({
                            "action": "workspace.read",
                            "resource": {"id": "A", "organization_id": null, "owner_subject": "owner",
                                         "active_member": false, "active": true}
                        }))
                        .send()
                        .await;
                    if matches!(&response, Ok(response) if response.status().is_success()) {
                        succeeded = true;
                        retried = attempt > 0;
                        break;
                    }
                }
                let elapsed = sent.elapsed().as_micros() as u64;
                if succeeded {
                    if retried {
                        recovered.fetch_add(1, Ordering::Relaxed);
                    } else {
                        ok.fetch_add(1, Ordering::Relaxed);
                    }
                    latencies.lock().await.push(elapsed);
                } else {
                    failed.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    for handle in handles {
        let _ = handle.await;
    }
    let elapsed = started.elapsed().as_secs_f64();
    let mut samples = latencies.lock().await.clone();
    samples.sort_unstable();
    let percentile = |value: f64| -> u64 {
        if samples.is_empty() {
            return 0;
        }
        let index = ((samples.len() as f64 - 1.0) * value).round() as usize;
        samples[index.min(samples.len() - 1)] / 1000
    };
    let ok = ok.load(Ordering::Relaxed);
    json!({
        "requests_ok": ok,
        "requests_recovered_on_retry": recovered.load(Ordering::Relaxed),
        "requests_failed": failed.load(Ordering::Relaxed),
        "throughput_per_second": (ok as f64 / elapsed.max(0.001) * 100.0).round() / 100.0,
        "p50_ms": percentile(0.50),
        "p95_ms": percentile(0.95),
        "p99_ms": percentile(0.99),
        "max_ms": samples.last().copied().unwrap_or(0) / 1000
    })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = args();
    let admin_url = std::env::var("DATABASE_URL")?;
    let database = format!("triad_bench_{}", Uuid::new_v4().simple());
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await?;
    sqlx::query(&format!("CREATE DATABASE {database}"))
        .execute(&admin)
        .await?;
    let bench_url = replace_database(&admin_url, &database);
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&bench_url)
        .await?;
    store::MIGRATOR.run(&pool).await?;

    let server = server_binary();
    eprintln!("bench: database {database} created, running migrations");
    run_cli(&server, &bench_url, "migrate", None).await?;
    eprintln!("bench: bootstrapping");
    run_cli(
        &server,
        &bench_url,
        "bootstrap",
        Some(json!({
            "name": "Bench Group", "mode": "strict", "system_admin": "sys",
            "security_admin": "sec", "audit_admin": "aud",
            "recovery_contacts": ["rec-a", "rec-b"]
        })),
    )
    .await?;

    let keys = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "secure random generator unavailable")?;
    let keypair = Ed25519KeyPair::from_pkcs8(keys.as_ref()).map_err(|_| "invalid key")?;
    let registered = store::apply_command(
        &pool,
        StoreCommand::RegisterApp {
            id: "bench-app".to_owned(),
            issuer: "bench-issuer".to_owned(),
            signing_public_key: URL_SAFE_NO_PAD.encode(keypair.public_key()),
        },
    )
    .await?;
    let publisher: Uuid = sqlx::query_scalar("SELECT id FROM person WHERE username = 'sys'")
        .fetch_one(&pool)
        .await?;
    let manifest = json!({
        "actions": [{
            "id": "workspace.read",
            "resource_type": "workspace",
            "pushdown": {"attributes": ["id", "active_member"], "ops": ["eq"]}
        }],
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
    });
    sqlx::query(
        "INSERT INTO application_capability (application_id, version, manifest, published_by)
         VALUES ('bench-app', 1, $1, $2)",
    )
    .bind(&manifest)
    .bind(publisher)
    .execute(&pool)
    .await?;
    let credential = registered["result"]["credential"]
        .as_str()
        .ok_or("missing credential")?
        .to_owned();
    let person = store::apply_command(
        &pool,
        StoreCommand::CreatePerson {
            username: "reader".to_owned(),
            organization_id: None,
        },
    )
    .await?;
    let person_id: Uuid = serde_json::from_value(person["result"]["id"].clone())?;
    store::apply_command(
        &pool,
        StoreCommand::BindIdentity {
            application_id: "bench-app".to_owned(),
            subject: "reader".to_owned(),
            person_id,
        },
    )
    .await?;
    for id in ["A", "B", "C"] {
        store::apply_command(
            &pool,
            StoreCommand::CreateGrant {
                application_id: "bench-app".to_owned(),
                person_id,
                action: "workspace.read".to_owned(),
                effect: Effect::Allow,
                scope: serde_json::from_value(
                    json!({"all": [{"op": "eq", "attribute": "id", "value": id}]}),
                )?,
                expires_on: None,
            },
        )
        .await?;
    }

    eprintln!(
        "bench: fixtures ready, starting {} instance(s)",
        args.instances
    );
    let mut children: Vec<Child> = Vec::new();
    let mut endpoints = Vec::new();
    for index in 0..args.instances {
        let port = 19100 + index;
        let child = Command::new(&server)
            .env("TRIAD_DATABASE_URL", &bench_url)
            .env("TRIAD_HTTP_ADDR", format!("127.0.0.1:{port}"))
            .env("TRIAD_CONSOLE_ORIGIN", format!("http://127.0.0.1:{port}"))
            .env("TRIAD_TOTP_KEY", URL_SAFE_NO_PAD.encode([7u8; 32]))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        children.push(child);
        endpoints.push(format!("http://127.0.0.1:{port}"));
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(2000))
        .build()?;
    for endpoint in &endpoints {
        for _ in 0..50 {
            if client.get(format!("{endpoint}/livez")).send().await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    eprintln!("bench: instances ready, running load");
    let keypair = Arc::new(keypair);
    let credential = Arc::new(credential);
    let endpoints = Arc::new(endpoints);
    let mut phases = Vec::new();
    let step_duration = (args.duration / args.steps.max(1)).max(1);
    for step in 0..args.steps {
        let rate = args.rate * (step + 1) / args.steps.max(1);
        let phase = run_phase(
            client.clone(),
            endpoints.clone(),
            keypair.clone(),
            credential.clone(),
            rate,
            Duration::from_secs(step_duration),
        )
        .await;
        phases.push(json!({"rate_target": rate, "result": phase}));
    }

    let failover = if let Some(kill_after) = args.kill_after {
        if let Some(child) = children.first_mut() {
            let _ = child.kill();
            let _ = child.wait();
            let window = run_phase(
                client.clone(),
                endpoints.clone(),
                keypair.clone(),
                credential.clone(),
                args.rate,
                Duration::from_secs(kill_after.max(1)),
            )
            .await;
            Some(json!({"killed_instance": 0, "window": window}))
        } else {
            None
        }
    } else {
        None
    };

    eprintln!("bench: stopping all instances");
    for child in children.iter_mut() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let all_down = run_phase(
        client.clone(),
        endpoints.clone(),
        keypair.clone(),
        credential.clone(),
        20,
        Duration::from_secs(2),
    )
    .await;

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "rate": args.rate,
            "duration_seconds": args.duration,
            "instances": args.instances,
            "phases": phases,
            "failover": failover,
            "all_instances_down": all_down
        }))?
    );

    eprintln!("bench: cleaning up");
    pool.close().await;
    sqlx::query(&format!("DROP DATABASE {database} WITH (FORCE)"))
        .execute(&admin)
        .await?;
    Ok(())
}
