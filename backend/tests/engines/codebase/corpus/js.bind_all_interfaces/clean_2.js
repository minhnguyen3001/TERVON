// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const http = require('http');

function start(handler) {
  return http.createServer(handler).listen({ port: 8080, host: 'localhost' });
}
