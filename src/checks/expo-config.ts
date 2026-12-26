import { atsFindings } from '../lib/ats';
import { DYNAMIC_CONFIGS, isExpo, STATIC_CONFIGS } from '../lib/expo';
import { exists, lineAt, readInside, stripComments } from '../lib/files';
import { fromFindings, result } from '../lib/result';
import type { Check, Finding } from '../types';

const ID = 'expo-config';
const TITLE = 'Expo config';

const staticFindings = (config: any, file: string): Finding[] => {
  const expo = config?.expo ?? config ?? {};
  const findings = atsFindings(expo.ios?.infoPlist?.NSAppTransportSecurity, file);
  const plugin = (expo.plugins ?? []).find((p: unknown) => Array.isArray(p) && p[0] === 'expo-build-properties');
  if (expo.android?.usesCleartextTraffic === true || plugin?.[1]?.android?.usesCleartextTraffic === true) {
    findings.push({ severity: 'fail', message: 'Android cleartext traffic enabled', file });
  }
  return findings;
};

const ENABLED = /^(true|yes)$/i;
const EXCEPTION = 'NS(?:Temporary)?(?:ThirdParty)?Exception';
const DYNAMIC_KEYS: { key: string; weak: RegExp; severity: Finding['severity'] }[] = [
  { key: 'NSAllowsArbitraryLoads', weak: ENABLED, severity: 'fail' },
  { key: 'usesCleartextTraffic', weak: ENABLED, severity: 'fail' },
  { key: 'NSAllowsArbitraryLoads(?:InWebContent|ForMedia)', weak: ENABLED, severity: 'warn' },
  { key: `${EXCEPTION}AllowsInsecureHTTPLoads`, weak: ENABLED, severity: 'warn' },
  { key: `${EXCEPTION}MinimumTLSVersion`, weak: /^TLSv1\.[01]$/i, severity: 'warn' },
  { key: `${EXCEPTION}RequiresForwardSecrecy`, weak: /^(false|no)$/i, severity: 'warn' },
];

/** app.config.js is code from the target project, so it is pattern-matched and never executed. */
const dynamicFindings = (source: string, file: string): Finding[] => {
  const code = stripComments(source);
  const findings: Finding[] = [];
  for (const { key, weak, severity } of DYNAMIC_KEYS) {
    for (const match of code.matchAll(new RegExp(`\\b(?:${key})\\b["']?\\s*:\\s*([^,}\\n]+)`, 'g'))) {
      const value = match[1].trim().replace(/^["'`]|["'`]$/g, '');
      const literal = /^(true|false|yes|no|TLSv1\.\d)$/i.test(value);
      if (literal && !weak.test(value)) continue;
      const name = match[0].split(/["':\s]/)[0];
      findings.push({
        severity: literal ? severity : 'warn',
        message: literal ? `${name}: ${value} (static text match)` : `${name} is computed at build time; verify it`,
        file,
        line: lineAt(code, match.index),
      });
    }
  }
  return findings;
};

export const expoConfig: Check = (context) => {
  if (!isExpo(context)) return result(ID, TITLE, 'skip', 'Not an Expo app');
  const { root } = context;
  const findings: Finding[] = [];
  let checked = 0;

  for (const file of [...STATIC_CONFIGS, ...DYNAMIC_CONFIGS]) {
    if (!exists(root, file)) continue;
    const content = readInside(root, file);
    try {
      if (content === undefined) throw new Error('unreadable');
      if (DYNAMIC_CONFIGS.includes(file)) findings.push(...dynamicFindings(content, file));
      else findings.push(...staticFindings(JSON.parse(content), file));
      checked += 1;
    } catch {
      findings.push({ severity: 'warn', message: 'config could not be read or parsed', file });
    }
  }
  if (checked === 0 && findings.length === 0) return result(ID, TITLE, 'warn', 'Expo app with no app config found');
  const dynamic = DYNAMIC_CONFIGS.some((file) => exists(root, file));
  return fromFindings(
    ID,
    TITLE,
    findings,
    dynamic ? 'No insecure literals found (dynamic config matched as text, not executed)' : 'No cleartext/ATS weakening',
  );
};
