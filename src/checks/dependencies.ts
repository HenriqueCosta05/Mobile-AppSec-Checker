import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { exists, readInside } from '../lib/files';
import { result } from '../lib/result';
import type { Check, CheckResult, CommandResult, Context, Finding } from '../types';

const ID = 'dependencies';
const TITLE = 'Dependency vulnerabilities';
const SEVERITIES = ['critical', 'high', 'moderate', 'low', 'info'] as const;

type Counts = Record<(typeof SEVERITIES)[number], number>;
type Manager = 'npm' | 'pnpm' | 'yarn' | 'yarn-berry';

const LOCKFILES: [string, 'npm' | 'pnpm' | 'yarn'][] = [
  ['package-lock.json', 'npm'],
  ['npm-shrinkwrap.json', 'npm'],
  ['pnpm-lock.yaml', 'pnpm'],
  ['yarn.lock', 'yarn'],
];

const detect = ({ root, pkg }: Context): { manager: Manager; lockfile: string } | undefined => {
  const present = LOCKFILES.filter(([file]) => exists(root, file));
  const declared = pkg.packageManager?.split('@')[0];
  const chosen = present.find(([, manager]) => manager === declared) ?? present[0];
  if (!chosen) return undefined;
  const [lockfile, manager] = chosen;
  const isBerry = manager === 'yarn' && /^__metadata:/m.test(fs.readFileSync(path.join(root, lockfile), 'utf8'));
  return { manager: isBerry ? 'yarn-berry' : manager, lockfile };
};

const command = (manager: Manager, prodOnly: boolean): [string, string[]] => {
  switch (manager) {
    case 'npm':
      return ['npm', ['audit', '--json', '--package-lock-only', '--ignore-scripts', ...(prodOnly ? ['--omit=dev'] : [])]];
    case 'pnpm':
      return ['pnpm', ['audit', '--json', ...(prodOnly ? ['--prod'] : [])]];
    case 'yarn':
      return ['yarn', ['audit', '--json', ...(prodOnly ? ['--groups', 'dependencies'] : [])]];
    case 'yarn-berry':
      return ['yarn', ['npm', 'audit', '--all', '--recursive', '--json', ...(prodOnly ? ['--environment', 'production'] : [])]];
  }
};

const parseJson = (text: string): any => {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
};

const toCounts = (raw: Partial<Counts>): Counts =>
  Object.fromEntries(SEVERITIES.map((s) => [s, Number(raw[s] ?? 0)])) as Counts;

/** Returns undefined whenever the output is not a recognised audit report: never assume zero. */
export const parseAudit = (manager: Manager, { code, stdout }: CommandResult): Counts | undefined => {
  const whole = parseJson(stdout);
  if (whole?.metadata?.vulnerabilities) return toCounts(whole.metadata.vulnerabilities);
  if (manager === 'npm' || manager === 'pnpm') return undefined;

  const lines = stdout.split('\n').filter((line) => line.trim()).map(parseJson);
  if (manager === 'yarn') {
    const summary = lines.find((line) => line?.type === 'auditSummary');
    return summary ? toCounts(summary.data.vulnerabilities) : undefined;
  }
  if (lines.length === 0) return code === 0 ? toCounts({}) : undefined;
  const severities = lines.map((line) => String(line?.children?.Severity ?? '').toLowerCase());
  if (severities.some((s) => !(SEVERITIES as readonly string[]).includes(s))) return undefined;
  const counts = toCounts({});
  for (const severity of severities) counts[severity as keyof Counts] += 1;
  return counts;
};

/**
 * Copies only the manifest and lockfile to a temp dir. This keeps the target untouched and stops
 * the package manager from loading project config that can run code or redirect the registry
 * (.yarnrc yarnPath, .pnpmfile.cjs, .npmrc).
 */
const stage = (context: Context, lockfile: string): string => {
  const { root, pkg } = context;
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'mobile-appsec-audit-'));
  const manifest = { ...pkg };
  delete manifest.devEngines;
  // Corepack may download whatever packageManager points at, so only exact Berry releases survive.
  if (!/^yarn@\d+\.\d+\.\d+(\+sha\d+\.[a-f0-9]+)?$/.test(manifest.packageManager ?? '')) {
    delete manifest.packageManager;
  }
  fs.writeFileSync(path.join(directory, 'package.json'), JSON.stringify(manifest));
  fs.copyFileSync(path.join(root, lockfile), path.join(directory, lockfile));
  return directory;
};

const notRun = (reason: string): CheckResult => result(ID, TITLE, 'warn', `Audit did NOT run: ${reason}`);

export const dependencies: Check = async (context) => {
  if (context.skipAudit) return result(ID, TITLE, 'skip', 'Skipped by --skip-audit');
  const detected = detect(context);
  if (!detected) return notRun('no lockfile in the project directory (monorepo root not searched)');
  // A symlinked manifest or lockfile must not pull in files from outside the project.
  if (readInside(context.root, 'package.json') === undefined) return notRun('package.json is unreadable');
  const realRoot = fs.realpathSync(context.root);
  if (!fs.realpathSync(path.join(context.root, detected.lockfile)).startsWith(realRoot + path.sep)) {
    return notRun(`${detected.lockfile} points outside the project`);
  }

  const directory = stage(context, detected.lockfile);
  try {
    const [bin, args] = command(detected.manager, context.prodOnly);
    const output = await context.run(bin, args, directory);
    if (output.error) return notRun(`${bin}: ${output.error}`);
    const counts = parseAudit(detected.manager, output);
    if (!counts) return notRun(`${bin} audit returned no report (offline, registry error or unsupported lockfile)`);

    const summary = SEVERITIES.map((s) => `${s} ${counts[s]}`).join(', ');
    const severe = counts.critical + counts.high;
    const total = SEVERITIES.reduce((sum, s) => sum + counts[s], 0);
    const findings: Finding[] = total
      ? [{ severity: severe ? 'fail' : 'warn', message: `${detected.manager} audit: ${summary}`, file: detected.lockfile }]
      : [];
    return {
      id: ID,
      title: TITLE,
      status: severe ? 'fail' : total ? 'warn' : 'pass',
      reason: `${detected.manager} audit: ${summary}`,
      findings,
    };
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
};
