# Architecture

The overall flow is in the [README](../README.md#how-it-works). Every check lives in `src/checks/`, and
`src/run.ts` runs them in order.

## Dependency audit

Source: [`src/checks/dependencies.ts`](../src/checks/dependencies.ts).

```mermaid
sequenceDiagram
    participant Run as runChecks
    participant Check as dependencies check
    participant Target as Target project
    participant Temp as Temp directory
    participant PM as npm, pnpm or yarn
    participant Registry as Registry audit endpoint

    Run->>Check: run
    alt --skip-audit
        Check-->>Run: skip
    else audit requested
        Check->>Target: look for a lockfile
        Note over Check,Target: packageManager in package.json breaks ties.<br/>A yarn.lock with __metadata means Yarn Berry.
        alt no lockfile, package.json unreadable, or lockfile links outside the project
            Check-->>Run: warn, audit did NOT run
        else lockfile usable
            Check->>Temp: create directory
            Check->>Temp: write a sanitized package.json
            Target->>Temp: copy the lockfile only
            Check->>PM: run the audit command inside Temp (120 s timeout)
            PM->>Registry: send dependency names and versions
            Registry-->>PM: advisories
            PM-->>Check: exit code and stdout
            Check->>Temp: delete directory (always, even on errors, before returning)
            alt could not start, timed out, or output is not an audit report
                Check-->>Run: warn, audit did NOT run
            else report parsed
                Check-->>Run: severity counts with fail, warn or pass
            end
        end
    end
```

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
