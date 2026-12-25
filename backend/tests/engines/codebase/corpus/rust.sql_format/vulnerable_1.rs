// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

async fn find(pool: &sqlx::PgPool, name: &str) {
    let q = sqlx::query(&format!("SELECT * FROM users WHERE name = '{}'", name));
    let _ = q.fetch_all(pool).await;
}
