// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
async function getUser(client, id) {
  return client.query({ text: 'SELECT * FROM users WHERE id = $1', values: [id] });
}
