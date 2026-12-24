// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const crypto = require('crypto');

function encrypt(key, iv, data) {
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([c.update(data), c.final(), c.getAuthTag()]);
}
