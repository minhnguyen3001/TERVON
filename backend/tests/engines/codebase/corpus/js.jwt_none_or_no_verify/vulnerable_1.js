// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const jwt = require('jsonwebtoken');

function isAdmin(token) {
  const payload = jwt.decode(token);
  return Boolean(payload && payload.admin);
}
