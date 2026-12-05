const path = require("path");

const uploads = path.join(__dirname, "uploads");

function download(req, res) {
  res.setHeader("Content-Security-Policy", "sandbox");
  res.sendFile(path.join(uploads, req.params.name));
}

function exportFile(req, res) {
  res.download(path.join(uploads, req.params.id));
}

module.exports = { download, exportFile };
