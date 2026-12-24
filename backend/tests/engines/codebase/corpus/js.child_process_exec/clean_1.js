// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const { execFile } = require('child_process');

function checkout(branch, cb) {
  execFile('git', ['checkout', branch], cb);
}
