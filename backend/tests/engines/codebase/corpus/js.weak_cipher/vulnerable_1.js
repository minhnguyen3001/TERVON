// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const crypto = require('crypto');

function encrypt(key, iv, data) {
  const c = crypto.createCipheriv('des-ede3-cbc', key, iv);
  return Buffer.concat([c.update(data), c.final()]);
}
