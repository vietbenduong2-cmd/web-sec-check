const docs = "Never call fetch(req.query.url) directly.";
const example = `fetch(${"req.query.url"})`;
const pattern = /fetch\(req\.query\.url\)/;
console.log(docs, example, pattern);
