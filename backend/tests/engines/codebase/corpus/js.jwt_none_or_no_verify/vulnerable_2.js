// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const jwt = require('jsonwebtoken');

function check(token, key) {
  return jwt.verify(token, key, { algorithms: ['none', 'HS256'] });
}
