// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const crypto = require('crypto');

function storePassword(password) {
  return crypto.createHash('md5').update(password).digest('hex');
}
