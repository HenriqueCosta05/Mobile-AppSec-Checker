<h1 align="center">mobile-appsec-checker</h1>
<h3 align="center">Static, read-only security checks for React Native and Expo apps you own</h3>

<p align="center">
  <img src="https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white" alt="TypeScript" />
  <img src="https://img.shields.io/badge/Node.js-5FA04E?style=for-the-badge&logo=nodedotjs&logoColor=white" alt="Node.js" />
  <img src="https://img.shields.io/badge/React_Native-20232A?style=for-the-badge&logo=react&logoColor=61DAFB" alt="React Native" />
  <img src="https://img.shields.io/badge/Expo-000020?style=for-the-badge&logo=expo&logoColor=white" alt="Expo" />
  <img src="https://img.shields.io/badge/License-MIT-1E40AF?style=for-the-badge" alt="License MIT" />
</p>

Static, read-only security posture checks for React Native and Expo apps **you own**. It reads files in the
directory you pass and never modifies it, runs none of its code, and never contacts your app or backend.

## Run it

Requires Node 20.19 or newer.

The package is **not published to npm yet**, so run it from a clone:

```sh
npm install                 # also builds
node bin/mobile-appsec-checker.js /path/to/your/app
node bin/mobile-appsec-checker.js fixtures/vulnerable-app --skip-audit   # sample with intentional findings
```

After publishing: `npx mobile-appsec-checker /path/to/your/app`.

| Option         | Effect |
| -------------- | ------ |
| `--json`       | Machine-readable report on stdout |
| `--strict`     | Exit 1 on warnings too |
| `--skip-audit` | Skip the dependency audit (the only step that uses the network) |
| `--prod`       | Audit production dependencies only |
| `--help`       | Usage |

Exit codes: `0` no failures, `1` failures (or warnings with `--strict`), `2` usage error, including a path that
is not a React Native / Expo project.

## What it checks

| Check | Fails on | Warns on |
| ----- | -------- | -------- |
| Dependency vulnerabilities (npm, pnpm, yarn, yarn Berry) | critical or high | moderate, low, info, **or the audit could not run** |
| Hardcoded secrets | AWS key IDs, private key blocks, GitHub / Slack / Stripe live tokens, high-entropy values assigned to `*key` / `*secret` / `*token` / `*password` names | Google API keys (often public by design; verify restrictions), other literals assigned to `*password` / `*pwd` names |
| Android manifest and network security config | `debuggable`, cleartext traffic, unguarded exported `provider` | backups allowed without `fullBackupContent`, other unguarded exported components, user CAs, per-domain cleartext |
| iOS Info.plist and entitlements | `NSAllowsArbitraryLoads`, `get-task-allow` | other ATS weakenings, wildcard associated domains or keychain groups |
| Expo config (`app.json`, `app.config.*`) | cleartext traffic or ATS disabled | values computed at build time |
| Credential storage (heuristic) | never | token-like `AsyncStorage` writes |
| TLS pinning | never | no pinning library or native configuration found |
| TLS certificate validation (JS, `.env*`, `package.json`) | `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `trusty: true`, `disableAllSecurity: true` | never |

A report also includes a manual OWASP MASVS checklist (STORAGE, NETWORK, AUTH). The tool verifies none of it.

`skip` means the check did not apply (for example, no `android/` directory). It verified nothing.

A missing `NSAppTransportSecurity` key is **not** flagged: that is the secure iOS default.

### Secrets

The whole project is scanned (including `.env*` files), except `node_modules`, `Pods` and build output. Values are
never printed. Silence a confirmed false positive (also for the TLS validation check) by putting `mobile-appsec-ignore` in a comment on the same line;
the report counts suppressions.

A local, git-ignored `.env` is reported too. React Native env values commonly end up in the app bundle, so treat
anything there that ships as public. In CI, git-ignored files are absent.

### Dependency audit

`package.json` and the lockfile are copied to a temporary directory and audited there. This keeps your project
untouched and prevents project config (`.yarnrc.yml`, `.pnpmfile.cjs`, `.npmrc`) from running code or redirecting
the request. Consequences:

- Dependency names and versions are sent to your **user-level** registry's audit endpoint.
- Project-level private registry settings are ignored.
- The lockfile must be in the directory you pass. In a monorepo, the audit reports that it did not run.
- The package manager must be on `PATH`. Yarn Berry also needs `packageManager` in `package.json` (Corepack).

## How it works

![Map of a mobile-appsec-checker run. Invalid arguments or a non React Native app exit 2. Otherwise eight checks run in order, each reading specific project files: dependency audit, hardcoded secrets, Android hardening, iOS transport security and entitlements, Expo config and TLS certificate validation can fail; credential storage and TLS pinning only warn. The results feed a console or JSON report, an exit code of 1 on any fail (or any warn with --strict), and a manual OWASP MASVS checklist that is not verified.](docs/diagrams/check-map.svg)

The dependency audit has the most moving parts; see [docs/architecture.md](docs/architecture.md).

## CI (GitHub Actions)

`ref` is pinned to a commit SHA; bump it deliberately when you want a newer version.

```yaml
name: appsec
on: [pull_request]
permissions:
  contents: read
jobs:
  appsec:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          path: app
      - uses: actions/checkout@v4
        with:
          repository: HenriqueCosta05/Mobile-AppSec-Checker
          ref: 41546081f001f1f598f9cd4310676228ba352791
          path: checker
          # token: ${{ secrets.CHECKER_REPO_TOKEN }}   # if the tool repository is private
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci
        working-directory: checker
      - run: corepack enable   # provides yarn and pnpm
      - run: node checker/bin/mobile-appsec-checker.js app --strict
```

`--strict` matters in CI: without it, an audit that could not run (offline, registry outage) is only a warning and
the job stays green. It also fails the job on the pinning warning, so drop it if you have decided not to pin.

## Limitations

This is not a penetration test or a MASVS review. A clean report means these specific patterns were not found.

- **Static only.** No runtime behaviour, traffic, device or backend is examined.
- **Heuristics.** Secret, credential-storage, pinning and `app.config.*` checks match text. Expect false positives
  and false negatives (indirection, wrappers, concatenation, values built at runtime).
- **Narrow TLS and storage matching.** Native trust managers and `URLSession` delegates are not analysed, and
  storage keys imported from another file are not followed. Plain React Native `fetch` ignores
  `rejectUnauthorized`; it takes effect in Node scripts and in libraries that honour it.
- **Source files, not the shipped binary.** Only the `main` Android manifest is read: not flavor or build-type
  manifests, and not what libraries merge in. Xcode build settings are not evaluated.
- **Expo CNG.** Without `android/` and `ios/`, native checks are skipped. Run `expo prebuild` on a **copy** first
  if you want them.
- **Not scanned:** symlinked files, files over 1 MB, binary files, git history.
- Pinning detection shows presence only, not that pins are correct or cover your hosts.

## Development

```sh
npm test
npm run build
```

## License

MIT. See [LICENSE](LICENSE).
