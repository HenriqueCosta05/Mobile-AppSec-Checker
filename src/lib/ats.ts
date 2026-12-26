import type { Finding } from '../types';

const LOCAL = /^(localhost|127\.0\.0\.1|.*\.local)$/;
const OLD_TLS = new Set(['TLSv1.0', 'TLSv1.1']);
/** Current exception keys, plus the legacy spellings for third-party and temporary exceptions. */
const PREFIXES = ['NSException', 'NSThirdPartyException', 'NSTemporaryException', 'NSTemporaryThirdPartyException'];

/** Plists sometimes spell booleans as strings ("YES", "true", "1"). */
const isTrue = (value: unknown): boolean => value === true || value === 1 || /^(yes|true|1)$/i.test(String(value));
const isFalse = (value: unknown): boolean => value === false || value === 0 || /^(no|false|0)$/i.test(String(value));

/** Shared by the Info.plist and Expo config checks: both describe the same ATS dictionary. */
export const atsFindings = (ats: any, file: string): Finding[] => {
  if (!ats || typeof ats !== 'object') return [];
  const findings: Finding[] = [];
  const add = (severity: Finding['severity'], message: string) => findings.push({ severity, message, file });

  if (isTrue(ats.NSAllowsArbitraryLoads)) add('fail', 'NSAllowsArbitraryLoads is true (ATS disabled)');
  for (const key of ['NSAllowsArbitraryLoadsInWebContent', 'NSAllowsArbitraryLoadsForMedia']) {
    if (isTrue(ats[key])) add('warn', `${key} is true`);
  }
  for (const [domain, rules] of Object.entries<any>(ats.NSExceptionDomains ?? {})) {
    if (LOCAL.test(domain)) continue;
    const any = (suffix: string, matches: (value: unknown) => boolean): unknown =>
      PREFIXES.map((prefix) => rules?.[prefix + suffix]).find((value) => value !== undefined && matches(value));
    if (any('AllowsInsecureHTTPLoads', isTrue) !== undefined) add('warn', `ATS allows insecure HTTP for ${domain}`);
    const tls = any('MinimumTLSVersion', (value) => OLD_TLS.has(String(value)));
    if (tls !== undefined) add('warn', `ATS allows ${tls} for ${domain}`);
    if (any('RequiresForwardSecrecy', isFalse) !== undefined) add('warn', `ATS disables forward secrecy for ${domain}`);
  }
  return findings;
};
