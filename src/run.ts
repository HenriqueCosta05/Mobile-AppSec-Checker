import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { androidManifest } from './checks/android-manifest';
import { dependencies } from './checks/dependencies';
import { expoConfig } from './checks/expo-config';
import { iosConfig } from './checks/ios-config';
import { secrets } from './checks/secrets';
import { tlsPinning } from './checks/tls-pinning';
import { tlsValidation } from './checks/tls-validation';
import { tokenStorage } from './checks/token-storage';
import { readInside } from './lib/files';
import { result } from './lib/result';
import type { Check, CheckResult, Context, Runner } from './types';

const CHECKS: [string, Check][] = [
  ['dependencies', dependencies],
  ['secrets', secrets],
  ['android-manifest', androidManifest],
  ['ios-config', iosConfig],
  ['expo-config', expoConfig],
  ['token-storage', tokenStorage],
  ['tls-pinning', tlsPinning],
  ['tls-validation', tlsValidation],
];

export const execRunner: Runner = (command, args, cwd) =>
  new Promise((resolve) => {
    execFile(
      command,
      args,
      {
        cwd,
        timeout: 120_000,
        maxBuffer: 64 * 1024 * 1024,
        // .cmd shims need a shell on Windows; every argument here is a constant.
        shell: process.platform === 'win32',
        env: { ...process.env, COREPACK_ENABLE_DOWNLOAD_PROMPT: '0' },
      },
      (error, stdout) => {
        const code = error ? (typeof error.code === 'number' ? error.code : null) : 0;
        // Audits exit non-zero when they find something; only spawn failures and timeouts are errors.
        const failure = error && code === null ? (error.killed ? 'timed out' : String(error.code ?? 'failed')) : undefined;
        resolve({ code, stdout, error: failure });
      },
    );
  });

/** Throws UsageError so that pointing at the wrong folder never produces a clean report. */
export class UsageError extends Error {
  override name = 'UsageError';
}

export const createContext = (target: string, options: Partial<Context> = {}): Context => {
  const root = path.resolve(target);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) throw new UsageError(`Not a directory: ${root}`);
  const raw = readInside(root, 'package.json');
  let pkg: Context['pkg'];
  try {
    pkg = JSON.parse(raw ?? '');
  } catch {
    throw new UsageError(`No readable package.json in ${root}`);
  }
  if (!pkg?.dependencies?.['react-native'] && !pkg?.dependencies?.expo) {
    throw new UsageError(`${root} does not depend on react-native or expo`);
  }
  return { skipAudit: false, prodOnly: false, run: execRunner, ...options, root, pkg };
};

export const runChecks = async (context: Context): Promise<CheckResult[]> => {
  const results: CheckResult[] = [];
  for (const [id, check] of CHECKS) {
    try {
      results.push(await check(context));
    } catch (error) {
      // Error messages can quote file contents (and so secrets): report the type only.
      const kind = error instanceof Error ? error.name : 'error';
      results.push(result(id, id, 'fail', `Check crashed (${kind}); nothing was verified`));
    }
  }
  return results;
};
