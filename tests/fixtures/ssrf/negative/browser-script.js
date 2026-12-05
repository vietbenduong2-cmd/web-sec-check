const searchParams = new URLSearchParams(window.location.search);
const next = searchParams.get("next");
fetch(next).then((res) => res.json());
