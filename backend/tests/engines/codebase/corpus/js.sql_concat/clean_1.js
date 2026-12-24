// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
async function getUser(db, id) {
  return db.query('SELECT * FROM users WHERE id = $1', [id]);
}
