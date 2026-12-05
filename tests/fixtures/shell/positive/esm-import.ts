import * as childProcess from "node:child_process";
import { exec as sh } from "child_process";
import type { Request, Response } from "express";

export function lookup(req: Request, res: Response) {
  const host = req.query.host as string;
  childProcess.execSync(`nslookup ${host}`);
  sh("ping -c 1 " + host, () => res.end());
}
