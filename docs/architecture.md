# Architecture

The overall flow is in the [README](../README.md#how-it-works). Every check lives in `src/checks/`, and
`src/run.ts` runs them in order.

## Dependency audit

Source: [`src/checks/dependencies.ts`](../src/checks/dependencies.ts).

![Sequence of the dependency audit. The checker finds the lockfile, which sets the package manager, writes a cleaned package.json and copies the lockfile into a temporary directory, and runs the audit there. The package manager sends package names and versions to the registry and gets advisories back; only this leaves your machine. The temporary directory is deleted even on errors. The check returns skip with --skip-audit, warn if it did not run or found only moderate, low or info advisories, fail on any critical or high advisory, and pass if there are none.](diagrams/audit-sequence.svg)

The result status is `fail` for any critical or high advisory, `warn` if there are only moderate, low or info
ones, and `pass` if there are none. Output that cannot be recognised is never read as zero vulnerabilities.

| Manager    | Command                                     | Added by `--prod`          |
| ---------- | ------------------------------------------- | -------------------------- |
| npm        | `npm audit --json --package-lock-only --ignore-scripts` | `--omit=dev`   |
| pnpm       | `pnpm audit --json`                         | `--prod`                   |
| Yarn 1     | `yarn audit --json`                         | `--groups dependencies`    |
| Yarn Berry | `yarn npm audit --all --recursive --json`   | `--environment production` |

Only the two files are copied, so project config such as `.yarnrc.yml`, `.pnpmfile.cjs` and `.npmrc` cannot run
code or redirect the request. The sanitized `package.json` drops `devEngines`, and keeps `packageManager` only
when it names an exact Yarn version, because Corepack may download whatever it points at.

## Diagrams

Sources are the `.html` files in [`diagrams/`](diagrams/); each `.svg` beside them is its export. The embedded
font is Plus Jakarta Sans (SIL Open Font License 1.1).
