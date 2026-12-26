import type { Finding } from '../types';

const LOCAL = /^(localhost|127\.0\.0\.1|.*\.local)$/;
const OLD_TLS = new Set(['TLSv1.0', 'TLSv1.1']);

/** Shared by the Info.plist and Expo config checks: both describe the same ATS dictionary. */
export const atsFindings = (ats: any, file: string): Finding[] => {
  if (!ats || typeof ats !== 'object') return [];
  const findings: Finding[] = [];
  const add = (severity: Finding['severity'], message: string) => findings.push({ severity, message, file });

  if (ats.NSAllowsArbitraryLoads === true) add('fail', 'NSAllowsArbitraryLoads is true (ATS disabled)');
  for (const key of ['NSAllowsArbitraryLoadsInWebContent', 'NSAllowsArbitraryLoadsForMedia']) {
    if (ats[key] === true) add('warn', `${key} is true`);
  }
  for (const [domain, rules] of Object.entries<any>(ats.NSExceptionDomains ?? {})) {
    if (LOCAL.test(domain)) continue;
    if (rules?.NSExceptionAllowsInsecureHTTPLoads === true) add('warn', `ATS allows insecure HTTP for ${domain}`);
    if (OLD_TLS.has(rules?.NSExceptionMinimumTLSVersion)) add('warn', `ATS allows ${rules.NSExceptionMinimumTLSVersion} for ${domain}`);
    if (rules?.NSExceptionRequiresForwardSecrecy === false) add('warn', `ATS disables forward secrecy for ${domain}`);
  }
  return findings;
};
