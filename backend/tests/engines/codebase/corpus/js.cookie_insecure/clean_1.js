// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const session = require('express-session');

function sessions(secret) {
  return session({ secret, cookie: { secure: true, httpOnly: true } });
}
