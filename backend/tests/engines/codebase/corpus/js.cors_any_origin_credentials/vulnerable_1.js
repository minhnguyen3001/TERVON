// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const express = require('express');
const cors = require('cors');

function build() {
  const app = express();
  app.use(cors({ origin: '*', credentials: true }));
  return app;
}
