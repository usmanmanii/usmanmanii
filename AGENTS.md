## Security rules

These apply to every coding agent working in this repository.

- After `git fetch`, run `node scripts/git-guard.mjs origin/<branch>` before pulling or merging. If it reports anything, stop and tell the user.
- Run `node scripts/git-guard.mjs` before the first npm script.
- A root `init` file, `node init` in package.json, or a forced update on a branch means stop and report it.
- `node scripts/git-guard.mjs install` installs the commit and push hooks. Never skip them with `--no-verify`.
