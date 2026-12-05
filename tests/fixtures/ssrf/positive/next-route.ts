import { NextResponse } from "next/server";

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const target = searchParams.get("url");
  const upstream = await fetch(target!);
  return NextResponse.json(await upstream.json());
}
