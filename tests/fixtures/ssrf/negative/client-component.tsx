"use client";

import { useSearchParams } from "next/navigation";

export default function Preview() {
  const params = useSearchParams();
  const load = async () => {
    const res = await fetch(params.get("src") ?? "/fallback");
    return res.blob();
  };
  return <button onClick={load}>Don't load</button>;
}
