// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

fn remove(conn: &rusqlite::Connection, id: &str) {
    let _ = conn.execute("DELETE FROM items WHERE id = ?1", [id]);
}
