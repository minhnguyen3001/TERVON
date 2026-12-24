// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
function removeByName(connection, name, cb) {
  connection.query("DELETE FROM t WHERE name = '" + name + "'", cb);
}
