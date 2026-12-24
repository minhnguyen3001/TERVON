// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
const API_BASE = "http://api.acme-corp.io/v2";

function itemsUrl(id) {
  return API_BASE + "/items/" + encodeURIComponent(id);
}
module.exports = { itemsUrl };
