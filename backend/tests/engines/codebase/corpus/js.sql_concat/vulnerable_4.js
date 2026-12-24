// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
async function getUser(db, id) {
  const sql = 'SELECT * FROM users WHERE id = ' + id;
  return db.query(sql);
}
