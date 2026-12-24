// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const crypto = require('crypto');

function sign(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest('hex');
}
