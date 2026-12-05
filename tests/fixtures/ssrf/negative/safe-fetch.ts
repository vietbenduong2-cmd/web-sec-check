import express from "express";

const app = express();
const allowed = new Set(["api.example.com", "cdn.example.com"]);

app.get("/item/:id", async (req, res) => {
  const response = await fetch(`https://api.example.com/items/${req.params.id}`);
  res.json(await response.json());
});

app.get("/search", async (req, res) => {
  const query = encodeURIComponent(String(req.query.q));
  const response = await fetch("https://api.example.com/search?q=" + query);
  res.json(await response.json());
});

app.get("/relay", async (req, res) => {
  const target = new URL(String(req.query.url));
  if (!allowed.has(target.hostname)) {
    res.status(400).end();
    return;
  }
  const response = await fetch(target);
  res.json(await response.json());
});

app.get("/checked", async (req, res) => {
  const link = String(req.query.link);
  if (!isAllowedUrl(link)) {
    res.status(400).end();
    return;
  }
  res.json(await (await fetch(link)).json());
});

app.get("/config", async (_req, res) => {
  const response = await fetch(`${process.env.CONFIG_URL}/settings`);
  res.json(await response.json());
});

app.get("/local", async (req, res) => {
  const response = await fetch("/api/items/" + req.params.id);
  res.json(await response.json());
});

app.get("/base", async (req, res) => {
  const api = "https://api.example.com/v1/";
  const response = await fetch(api + req.query.item);
  res.json(await response.json());
});

function isAllowedUrl(value: string) {
  return value.startsWith("https://api.example.com/");
}
