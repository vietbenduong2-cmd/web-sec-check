const { exec, execFile, spawn, execSync } = require("child_process");
const shellQuote = require("shell-quote");

exec("ls -la", () => {});
execSync("git rev-parse HEAD");
execFile("git", ["log", "-1", process.argv[2]], () => {});
spawn("convert", [process.argv[2], "out.png"]);
spawn("npm", ["install"], { shell: true });
spawn(process.argv[2], ["--help"], { shell: false });
exec(`git checkout ${shellQuote.quote([process.argv[2]])}`);
const template = `static text`;
execSync(template);
