// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const crypto = require('crypto');

function etag(body) {
  return '"' + crypto.createHash('md5').update(body).digest('hex') + '"';
}
