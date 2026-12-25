//! Small helper for acceptance runs: creates or drops a database next to the
//! one in `DATABASE_URL`, so an empty instance can be prepared without a
//! PostgreSQL client.
use sqlx::postgres::PgPoolOptions;

fn replace_database(url: &str, database: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => match rest.rsplit_once('/') {
            Some((prefix, _)) => format!("{scheme}://{prefix}/{database}"),
            None => format!("{scheme}://{rest}/{database}"),
        },
        None => format!("{url}/{database}"),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut raw = std::env::args().skip(1);
    let action = raw
        .next()
        .ok_or("usage: triad-prepare create|drop <database>")?;
    let database = raw
        .next()
        .ok_or("usage: triad-prepare create|drop <database>")?;
    if !database
        .chars()
        .all(|value| value.is_ascii_alphanumeric() || value == '_')
    {
        return Err("database name must be alphanumeric".into());
    }
    let admin_url = std::env::var("DATABASE_URL")?;
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await?;
    match action.as_str() {
        "create" => {
            sqlx::query(&format!("CREATE DATABASE {database}"))
                .execute(&admin)
                .await?;
            println!("{}", replace_database(&admin_url, &database));
        }
        "drop" => {
            sqlx::query(&format!("DROP DATABASE {database} WITH (FORCE)"))
                .execute(&admin)
                .await?;
        }
        other => return Err(format!("unknown action {other}").into()),
    }
    Ok(())
}
