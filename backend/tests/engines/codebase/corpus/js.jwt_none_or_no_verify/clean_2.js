// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const jwt = require('jsonwebtoken');

function check(token, keys) {
  const header = jwt.decode(token, { complete: true }).header;
  return jwt.verify(token, keys[header.kid], { algorithms: ['RS256'] });
}
