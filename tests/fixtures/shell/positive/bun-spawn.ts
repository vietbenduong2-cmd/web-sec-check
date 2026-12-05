import { execSync } from "node:child_process";

export function build(target: string) {
  Bun.spawn(["bash", "-c", `make ${target}`]);
}

export function version(tool: string) {
  return execSync(`${tool} --version`).toString();
}
