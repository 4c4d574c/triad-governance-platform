use std::{
    env,
    io::{self, Read},
    net::SocketAddr,
    time::Duration,
};

use sqlx::postgres::PgPoolOptions;
use triad_governance::{api, console, identity, operations, scim, sso, store};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let command = env::args().nth(1).unwrap_or_else(|| "serve".to_owned());
    if command == "--help" || command == "-h" {
        println!(
            "triad-governance [serve | migrate | bootstrap | apply | prune-audit | audit-digest | backup]\nbootstrap and apply read one JSON object from stdin.\nprune-audit removes events past the configured retention; audit-digest prints the trail digest for restore verification.\nbackup <directory> runs pg_dump and the audit digest against the same exported snapshot.\nSet TRIAD_DATABASE_URL and optionally TRIAD_HTTP_ADDR (default 127.0.0.1:8080)."
        );
        return Ok(());
    }
    if !matches!(
        command.as_str(),
        "serve" | "migrate" | "bootstrap" | "apply" | "prune-audit" | "audit-digest" | "backup"
    ) {
        return Err("unknown command; use --help".into());
    }
    if command == "serve" && env::var("TRIAD_TOTP_KEY").is_err() {
        return Err("TRIAD_TOTP_KEY is required for serve (32-byte base64url key)".into());
    }
    tracing_subscriber::fmt()
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
    let database_url = env::var("TRIAD_DATABASE_URL")?;
    let mut options = PgPoolOptions::new()
        .max_connections(16)
        .acquire_timeout(Duration::from_secs(2));
    // Online requests must stay bounded. Maintenance commands (migrations,
    // audit digest, pruning, backup preparation) may legitimately run longer
    // than two seconds on a production-sized audit table.
    if command == "serve" {
        options = options.after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET statement_timeout = '2s'")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        });
    }
    let pool = options.connect(&database_url).await?;
    match command.as_str() {
        "migrate" => store::MIGRATOR.run(&pool).await?,
        "bootstrap" => println!(
            "{}",
            store::bootstrap(&pool, serde_json::from_slice(&read_input()?)?).await?
        ),
        "apply" => println!(
            "{}",
            store::apply_command(&pool, serde_json::from_slice(&read_input()?)?).await?
        ),
        "prune-audit" => println!("{}", store::prune_audit(&pool).await?),
        "audit-digest" => println!("{}", store::audit_digest(&pool).await?),
        "backup" => {
            let output = env::args().nth(2).unwrap_or_else(|| "backup".to_owned());
            println!("{}", store::backup(&pool, &database_url, &output).await?);
        }
        "serve" => {
            let router = console::router_from_env(pool.clone())?
                .merge(operations::router(pool.clone()))
                .merge(identity::router(pool.clone()))
                .merge(sso::router(pool.clone()))
                .merge(scim::router(pool.clone()))
                .merge(api::router(pool))
                .layer(axum::middleware::from_fn(log_request));
            let addr: SocketAddr = env::var("TRIAD_HTTP_ADDR")
                .unwrap_or_else(|_| "127.0.0.1:8080".into())
                .parse()?;
            let listener = tokio::net::TcpListener::bind(addr).await?;
            tracing::info!("triad-governance listening on {}", listener.local_addr()?);
            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown_signal())
                .await?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

async fn log_request(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let started = std::time::Instant::now();
    triad_governance::metrics::observe_start();
    let response = next.run(request).await;
    triad_governance::metrics::observe_end(response.status().as_u16());
    tracing::info!(
        method = %method,
        path = %path,
        status = %response.status().as_u16(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "request"
    );
    response
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn read_input() -> io::Result<Vec<u8>> {
    const LIMIT: usize = 8192;
    let mut input = Vec::new();
    io::stdin().take(LIMIT as u64 + 1).read_to_end(&mut input)?;
    if input.len() > LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "input exceeds 8192 bytes",
        ));
    }
    Ok(input)
}
