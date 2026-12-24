// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const crypto = require('crypto');

function encrypt(key, iv, data) {
  const c = crypto.createCipheriv('chacha20-poly1305', key, iv, { authTagLength: 16 });
  return c.update(data);
}
