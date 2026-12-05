const express = require("express");

const app = express();

app.post("/login", (req, res) => {
  res.cookie("session", createSession(req.body.user));
  res.cookie("theme", "dark", { sameSite: "none", secure: true });
  res.cookie("refresh_token", "value", { httpOnly: false, secure: true });
  res.cookie(req.body.name, "1", { sameSite: "None", secure: true });
  res.end();
});

function createSession(user) {
  return String(user);
}
