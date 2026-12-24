// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
function allowAll(req, res, next) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  next();
}
