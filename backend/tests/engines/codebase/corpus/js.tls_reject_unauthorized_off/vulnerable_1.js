// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const https = require('https');

function call(host, cb) {
  return https.request({ host, path: '/', rejectUnauthorized: false }, cb);
}
