// Blocks commits and pushes that carry the known obfuscated payload (security/INCIDENT.md).
// It reads files out of git as data and never runs them.
//
//   npm run guard:install   copy this into .git/hooks, where a pull cannot change it
//   npm run guard           check what is staged and tracked now
//   npm run guard -- <ref>  check a branch or commit, e.g. origin/main after a fetch
import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";

const CODE = /\.([cm]?[jt]sx?)$/i;
const FONT = /\.(ttf|otf|woff2?)$/i;
const FONT_MAGIC = ["\x00\x01\x00\x00", "OTTO", "true", "ttcf", "wOFF", "wOF2"];
const MARKERS = [
  /global\[['"][!e]['"]\]\s*=/,
  /global\.i\s*=\s*['"]/,
  /global\._t_[su]\b/,
  /\/\*(M|RS)26\d{4}[A-Z]?\*\//,
];

const needsContent = (path) =>
  CODE.test(path) || FONT.test(path) || /(^|\/)(package|tasks)\.json$/.test(path);

function pathProblem(path) {
  const name = basename(path);
  if (name === "init") return "file named `init` (the payload dropper)";
  if (/^\.env(\..+)?$/.test(name) && !name.endsWith(".example")) return "environment file with secrets";
  return null;
}

export function inspect(path, content) {
  const problems = [];
  const named = pathProblem(path);
  if (named) problems.push(named);
  if (!content) return problems;

  if (FONT.test(path)) {
    const magic = content.subarray(0, 4).toString("latin1");
    if (!FONT_MAGIC.includes(magic)) problems.push("font file that is not a font");
    return problems;
  }

  const text = content.toString("utf8");
  if (/(^|\/)package\.json$/.test(path) && /\bnode\s+(\.\/)?init(?=$|[\s"'&;|])/.test(text)) {
    problems.push("npm script runs `node init`");
  }
  if (/(^|\/)\.vscode\/tasks\.json$/.test(path) && text.includes("folderOpen")) {
    problems.push("VS Code task that runs when the folder is opened");
  }
  if (CODE.test(path)) {
    const lines = text.split("\n");
    if (lines.some((line) => /[ \t]{150,}[^ \t\r]/.test(line))) {
      problems.push("code hidden far off the right edge of a line");
    }
    if (/\.config\.[cm]?[jt]s$/.test(path) && lines.some((line) => line.length > 2000)) {
      problems.push("obfuscated-looking line in a config file");
    }
    if (MARKERS.some((marker) => marker.test(text))) problems.push("known payload marker");
  }
  return problems;
}

function git(args, input) {
  const result = spawnSync("git", args, { input, maxBuffer: 1024 ** 3 });
  if (result.status !== 0) throw new Error(`git ${args[0]} failed: ${result.stderr}`);
  return result.stdout;
}

const records = (args) => git(args).toString("utf8").split("\0").filter(Boolean);

// Entries are [objectId, path].
const stagedFiles = () =>
  records(["ls-files", "-s", "-z"]).map((record) => {
    const [meta, path] = record.split("\t");
    return [meta.split(" ")[1], path];
  });

const treeFiles = (ref) =>
  records(["ls-tree", "-r", "-z", "--full-tree", ref]).map((record) => {
    const [meta, path] = record.split("\t");
    return [meta.split(" ")[2], path];
  });

// Files added or changed by commits that no remote has yet, so a secret or payload
// removed by a later commit still cannot be pushed inside the history.
function unpushedFiles(tip) {
  const files = [];
  for (const commit of git(["rev-list", tip, "--not", "--remotes"]).toString().split("\n").filter(Boolean)) {
    const out = records(["diff-tree", "-r", "-m", "--root", "--no-commit-id", "--no-renames", "-z", commit]);
    for (let i = 0; i + 1 < out.length; i += 2) {
      const [, mode, , id] = out[i].split(" ");
      if (mode !== "000000") files.push([id, out[i + 1]]);
    }
  }
  return files;
}

export function scan(files) {
  const unique = [...new Map(files.map((file) => [file.join("\0"), file])).values()];
  const wanted = [...new Set(unique.filter(([, path]) => needsContent(path)).map(([id]) => id))];
  const contents = new Map();
  if (wanted.length) {
    const out = git(["cat-file", "--batch"], wanted.join("\n") + "\n");
    let at = 0;
    for (const id of wanted) {
      const end = out.indexOf(10, at);
      const [, type, size] = out.subarray(at, end).toString().split(" ");
      if (type !== "blob") {
        at = end + 1;
        continue;
      }
      contents.set(id, out.subarray(end + 1, end + 1 + Number(size)));
      at = end + Number(size) + 2;
    }
  }
  const found = new Set();
  for (const [id, path] of unique) {
    for (const problem of inspect(path, contents.get(id))) found.add(`${path}: ${problem}`);
  }
  return [...found];
}

function report(found, heading) {
  if (!found.length) return 0;
  console.error(`\n[git-guard] ${heading}\n${found.map((line) => `  - ${line}`).join("\n")}`);
  console.error("\nDo not run npm or open this folder in VS Code until these are explained. See security/INCIDENT.md.\n");
  return 1;
}

function install() {
  const hooks = git(["rev-parse", "--git-path", "hooks"]).toString().trim();
  const modes = ["pre-commit", "pre-merge-commit", "pre-push", "post-merge", "post-checkout"];
  for (const mode of modes) {
    const file = join(hooks, mode);
    if (existsSync(file) && !readFileSync(file, "utf8").includes("git-guard")) {
      throw new Error(`${file} already exists and is not ours. Merge it by hand.`);
    }
  }
  copyFileSync(fileURLToPath(import.meta.url), join(hooks, "git-guard.mjs"));
  for (const mode of modes) {
    const file = join(hooks, mode);
    writeFileSync(file, `#!/bin/sh\nexec node "$(dirname "$0")/git-guard.mjs" ${mode} "$@"\n`);
    chmodSync(file, 0o755);
  }
  console.log(`[git-guard] installed in ${hooks}: ${modes.join(", ")}`);
}

function main([mode]) {
  if (mode === "install") return install();
  if (mode === "pre-commit" || mode === "pre-merge-commit") {
    return report(scan(stagedFiles()), "Commit blocked:");
  }
  if (mode === "pre-push") {
    const files = [];
    for (const line of readFileSync(0, "utf8").split("\n").filter(Boolean)) {
      const tip = line.split(" ")[1];
      if (!/^0+$/.test(tip)) files.push(...treeFiles(tip), ...unpushedFiles(tip));
    }
    return report(scan(files), "Push blocked:");
  }
  if (mode === "post-merge" || mode === "post-checkout") {
    return report(scan(stagedFiles()), "WARNING: the code you just received looks infected:");
  }
  const code = report(scan(mode ? treeFiles(mode) : stagedFiles()), `Problems in ${mode || "the index"}:`);
  if (!code) console.log(`[git-guard] ${mode || "index"}: nothing suspicious found`);
  return code;
}

if (process.argv[1] && basename(process.argv[1]) === "git-guard.mjs") {
  try {
    process.exitCode = main(process.argv.slice(2)) || 0;
  } catch (error) {
    // Fail closed: a check that could not run must not let a commit through.
    console.error(`[git-guard] ${error.message}`);
    process.exitCode = 1;
  }
}
