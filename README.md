# rn-appsec-checkup

Static, read-only security posture checks for React Native and Expo apps **you own**. It reads files in the
directory you pass and never modifies it, runs none of its code, and never contacts your app or backend.

## Run it

Requires Node 20.19 or newer.

The package is **not published to npm yet**, so run it from a clone:

```sh
npm install                 # also builds
node bin/rn-appsec-checkup.js /path/to/your/app
node bin/rn-appsec-checkup.js fixtures/vulnerable-app --skip-audit   # sample with intentional findings
```

After publishing: `npx rn-appsec-checkup /path/to/your/app`.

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
| Hardcoded secrets | AWS key IDs, private key blocks, GitHub / Slack / Stripe live tokens, high-entropy values assigned to `*key` / `*secret` / `*token` / `*password` names | Google API keys (often public by design; verify restrictions) |
| Android manifest and network security config | `debuggable`, cleartext traffic, unguarded exported `provider` | backups allowed without `fullBackupContent`, other unguarded exported components, user CAs, per-domain cleartext |
| iOS Info.plist and entitlements | `NSAllowsArbitraryLoads`, `get-task-allow` | other ATS weakenings, wildcard associated domains or keychain groups |
| Expo config (`app.json`, `app.config.*`) | cleartext traffic or ATS disabled | values computed at build time |
| Credential storage (heuristic) | never | token-like `AsyncStorage` writes |
| TLS pinning | never | no pinning library or native configuration found |

A report also includes a manual OWASP MASVS checklist (STORAGE, NETWORK, AUTH). The tool verifies none of it.

`skip` means the check did not apply (for example, no `android/` directory). It verified nothing.

A missing `NSAppTransportSecurity` key is **not** flagged: that is the secure iOS default.

### Secrets

The whole project is scanned (including `.env*` files), except `node_modules`, `Pods` and build output. Values are
never printed. Silence a confirmed false positive by putting `rn-appsec-ignore` in a comment on the same line;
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

## CI (GitHub Actions)

Replace `<owner>` with where this repository lives, and pin `ref` to a commit SHA.

```yaml
name: appsec
on: [pull_request]
permissions:
  contents: read
jobs:
  checkup:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          path: app
      - uses: actions/checkout@v4
        with:
          repository: <owner>/rn-appsec-checkup
          ref: main
          path: checkup
          # token: ${{ secrets.CHECKUP_REPO_TOKEN }}   # if the tool repository is private
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci
        working-directory: checkup
      - run: corepack enable   # provides yarn and pnpm
      - run: node checkup/bin/rn-appsec-checkup.js app --strict
```

`--strict` matters in CI: without it, an audit that could not run (offline, registry outage) is only a warning and
the job stays green. It also fails the job on the pinning warning, so drop it if you have decided not to pin.

## Limitations

This is not a penetration test or a MASVS review. A clean report means these specific patterns were not found.

- **Static only.** No runtime behaviour, traffic, device or backend is examined.
- **Heuristics.** Secret, credential-storage, pinning and `app.config.*` checks match text. Expect false positives
  and false negatives (indirection, wrappers, concatenation, values built at runtime).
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
