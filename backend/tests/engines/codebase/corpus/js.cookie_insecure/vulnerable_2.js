// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
function login(req, res) {
  res.cookie('sid', req.sid, { httpOnly: false });
  res.end();
}
