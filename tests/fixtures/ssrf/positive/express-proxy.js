const express = require("express");
const axios = require("axios");

const app = express();

app.get("/proxy", async (req, res) => {
  const response = await fetch(req.query.url);
  res.send(await response.text());
});

app.post("/hook", async (req, res) => {
  const { callback } = req.body;
  await axios.post(callback, { ok: true });
  res.sendStatus(204);
});

app.get("/image", async (req, res) => {
  const target = `https://${req.query.host}/logo.png`;
  const image = await axios({ method: "get", url: target });
  res.send(image.data);
});

app.get("/join", async (req, res) => {
  const response = await fetch("https://api.example.com" + req.query.path);
  res.send(await response.text());
});
