import { IGNORE_MARKER, readInside, stripComments, TEST_FILE, walk } from '../lib/files';
import { fromFindings } from '../lib/result';
import type { Check, Finding } from '../types';

const SCANNED = /(\.[cm]?[jt]sx?|(^|\/)\.env[^/]*|(^|\/)package\.json)$/;

const DISABLED: [string, RegExp][] = [
  ['rejectUnauthorized: false', /\brejectUnauthorized\b["']?\s*[:=]\s*(false|0)\b/],
  ['NODE_TLS_REJECT_UNAUTHORIZED=0', /\bNODE_TLS_REJECT_UNAUTHORIZED\b["'`]?\]?\s*[:=]\s*["'`]?0\b/],
  ['trusty: true (react-native-blob-util)', /\btrusty\b["']?\s*:\s*true\b/],
  ['disableAllSecurity: true (react-native-ssl-pinning)', /\bdisableAllSecurity\b["']?\s*:\s*true\b/],
];

/** JS, env and package.json only: native trust managers and URLSession delegates are not analysed. */
export const tlsValidation: Check = ({ root }) => {
  const findings: Finding[] = [];
  let ignored = 0;
  for (const file of walk(root).files) {
    if (!SCANNED.test(file) || TEST_FILE.test(file)) continue;
    const content = readInside(root, file);
    if (content === undefined) continue;
    const isEnv = /(^|\/)\.env[^/]*$/.test(file);
    const lines = content.split('\n');
    const code = isEnv ? lines.map((line) => (line.trimStart().startsWith('#') ? '' : line)) : stripComments(content).split('\n');
    code.forEach((line, index) => {
      const match = DISABLED.find(([, pattern]) => pattern.test(line));
      if (!match) return;
      if (lines[index].includes(IGNORE_MARKER)) {
        ignored += 1;
        return;
      }
      findings.push({ severity: 'fail', message: `certificate validation disabled: ${match[0]}`, file, line: index + 1 });
    });
  }
  const outcome = fromFindings('tls-validation', 'TLS certificate validation', findings, 'No known JS switch disabling validation');
  return ignored ? { ...outcome, reason: `${outcome.reason}; ${ignored} finding(s) suppressed by ${IGNORE_MARKER}` } : outcome;
};
