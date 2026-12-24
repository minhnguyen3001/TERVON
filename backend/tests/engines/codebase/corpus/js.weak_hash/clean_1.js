// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const crypto = require('crypto');

function digest(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}
