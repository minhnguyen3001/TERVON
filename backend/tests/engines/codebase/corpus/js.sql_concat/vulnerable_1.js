// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
async function getUser(db, req) {
  return db.query("SELECT * FROM users WHERE id = " + req.params.id);
}
