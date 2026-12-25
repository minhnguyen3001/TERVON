// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

fn sorted(client: &mut postgres::Client, column: &str) {
    let _ = client.query(format!("SELECT * FROM t ORDER BY {}", column).as_str(), &[]);
}
