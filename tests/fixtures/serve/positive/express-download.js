const express = require("express");
const path = require("path");

const app = express();
const uploads = path.join(__dirname, "uploads");

app.use("/assets", express.static(path.join(__dirname, "public")));

app.get("/files/:name", (req, res) => {
  res.sendFile(path.join(uploads, req.params.name));
});

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.listen(3000);
