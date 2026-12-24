// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const tls = require('tls');

function connect(host) {
  return tls.connect(443, host, { minVersion: 'TLSv1.2' });
}
