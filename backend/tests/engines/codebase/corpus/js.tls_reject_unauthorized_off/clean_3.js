// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
function warnIfInsecure() {
  if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
    console.warn('TLS certificate checks are off');
  }
}
