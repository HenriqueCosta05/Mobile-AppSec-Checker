import { parse } from 'plist';
import { atsFindings } from '../lib/ats';
import { readInside, walk } from '../lib/files';
import { fromFindings, result } from '../lib/result';
import type { Check, Finding } from '../types';

const ID = 'ios-config';
const TITLE = 'iOS Info.plist / entitlements';

const readPlist = (root: string, file: string): any => {
  const content = readInside(root, file);
  if (content === undefined) return undefined;
  try {
    return parse(content);
  } catch {
    return undefined;
  }
};

const entitlementFindings = (entitlements: any, file: string): Finding[] => {
  const findings: Finding[] = [];
  const add = (severity: Finding['severity'], message: string) => findings.push({ severity, message, file });

  if (entitlements['get-task-allow'] === true) add('fail', 'get-task-allow is true (debugger can attach)');
  for (const domain of entitlements['com.apple.developer.associated-domains'] ?? []) {
    if (String(domain).includes('*')) add('warn', `wildcard associated domain ${domain}`);
    if (String(domain).includes('mode=developer')) add('warn', `developer-mode associated domain ${domain}`);
  }
  for (const group of entitlements['keychain-access-groups'] ?? []) {
    if (String(group).includes('*')) add('warn', `wildcard keychain access group ${group}`);
  }
  return findings;
};

export const iosConfig: Check = ({ root }) => {
  const native = walk(root).files.filter((file) => file.startsWith('ios/') && !/Tests\//.test(file));
  const plists = native.filter((file) => /(^|\/)[^/]*Info\.plist$/.test(file) && !/GoogleService/.test(file));
  const entitlements = native.filter((file) => file.endsWith('.entitlements'));
  if (plists.length === 0 && entitlements.length === 0) {
    return result(ID, TITLE, 'skip', 'No iOS Info.plist or entitlements (Expo CNG app? run `expo prebuild`)');
  }

  const findings: Finding[] = [];
  for (const file of [...plists, ...entitlements]) {
    const data = readPlist(root, file);
    if (!data || typeof data !== 'object') {
      findings.push({ severity: 'warn', message: 'file could not be parsed; nothing was verified', file });
    } else if (file.endsWith('.entitlements')) {
      findings.push(...entitlementFindings(data, file));
    } else {
      findings.push(...atsFindings(data.NSAppTransportSecurity, file));
    }
  }
  return fromFindings(ID, TITLE, findings, 'ATS not weakened; no broad entitlements');
};
