// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

const TABLE: &str = "t";

fn count(client: &mut postgres::Client) {
    let _ = client.query(format!("SELECT count(*) FROM {}", TABLE).as_str(), &[]);
}
