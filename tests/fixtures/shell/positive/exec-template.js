const { exec, execSync: run } = require("child_process");
const util = require("util");
const cp = require("node:child_process");

const execAsync = util.promisify(exec);

function convert(input, output) {
  return execAsync(`convert ${input} ${output}`);
}

function handler(req, res) {
  exec("git log " + req.query.branch, (error, stdout) => res.send(stdout));
}

function archive(dir) {
  const command = `tar -czf backup.tgz ${dir}`;
  run(command);
}

function remove(req) {
  cp.spawn("rm", ["-rf", req.body.path], { shell: true });
}

function script(name) {
  cp.spawnSync("sh", ["-c", name]);
}

module.exports = { convert, handler, archive, remove, script };
