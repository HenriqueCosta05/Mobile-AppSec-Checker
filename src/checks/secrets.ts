import { IGNORE_MARKER, readInside, walk } from '../lib/files';
import { fromFindings } from '../lib/result';
import type { Check, Finding } from '../types';

const SCANNED = /(\.([cm]?[jt]sx?|json|ya?ml|xml|plist|gradle|kts|properties|java|kt|swift|m|mm|h|xcconfig|entitlements|toml|sh)|(^|\/)(\.env[^/]*|Podfile|Fastfile|Appfile))$/;
const LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|Podfile\.lock)$/;
const UNQUOTED_FILES = /(^|\/)\.env[^/]*$|\.(properties|xcconfig|ya?ml|toml|sh)$/;

const KNOWN: { name: string; pattern: RegExp; severity: Finding['severity'] }[] = [
  { name: 'AWS access key ID', pattern: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/, severity: 'fail' },
  { name: 'private key block', pattern: /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----/, severity: 'fail' },
  { name: 'GitHub token', pattern: /\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})/, severity: 'fail' },
  { name: 'Stripe live secret key', pattern: /\b[sr]k_live_[A-Za-z0-9]{20,}/, severity: 'fail' },
  { name: 'Slack token', pattern: /\bxox[abprs]-[A-Za-z0-9-]{20,}/, severity: 'fail' },
  // Firebase client keys are public by design, so this needs a human rather than a red build.
  { name: 'Google API key (verify it is restricted)', pattern: /\bAIza[0-9A-Za-z_-]{35}/, severity: 'warn' },
];

const SENSITIVE_NAME = /(api[_-]?key|access[_-]?key|private[_-]?key|secret|token|passw(or)?d|credential|[_-]key$|Key$)/i;
const QUOTED = /([A-Za-z_][\w.-]{0,80})["']?\s{0,8}(?::\s{0,8}[\w<>| ]{1,40}?)?\s{0,8}[=:]\s{0,8}(["'`])([^"'`\n]{8,512})\2/g;
const UNQUOTED = /^\s*(?:export\s+)?([A-Za-z_][\w.-]{0,80})\s{0,8}[=:]\s{0,8}([^\s"'`#]{8,512})\s*$/g;
const PLACEHOLDER = /(your[_-]|example|changeme|placeholder|dummy|xxxx|<|>|\$\{|\$\(|process\.env|^https?:\/\/)/i;

export const entropy = (value: string): number => {
  const counts = new Map<string, number>();
  for (const char of value) counts.set(char, (counts.get(char) ?? 0) + 1);
  return [...counts.values()].reduce((sum, n) => sum - (n / value.length) * Math.log2(n / value.length), 0);
};

const looksSecret = (value: string): boolean =>
  value.length >= 12 &&
  !/\s/.test(value) &&
  !PLACEHOLDER.test(value) &&
  /\d/.test(value) &&
  /[A-Za-z]/.test(value) &&
  entropy(value) >= (/^[0-9a-f]+$/i.test(value) ? 3 : 3.3);

const PASSWORD_NAME = /(passw(or)?d|passwd|pwd)$/i;
const UI_IDENTIFIER = /(screen|field|input|label|route|key|url)$/i;
const SINGLE_WORD = /^[A-Z]?[a-z]+$/;

const normalize = (text: string): string => text.replace(/[^A-Za-z]/g, '').toLowerCase();

/**
 * Real passwords often have no digits and low entropy, so only the name gives them away. So do form
 * labels, field names and route names, which are excluded here; what is left is still only a warning.
 */
const looksPassword = (name: string, value: string, quoted: boolean): boolean => {
  const bare = normalize(name);
  return (
    PASSWORD_NAME.test(name) &&
    value.length >= 8 &&
    !/\s/.test(value) &&
    !value.startsWith('/') &&
    !PLACEHOLDER.test(value) &&
    !UI_IDENTIFIER.test(value) &&
    !(quoted && SINGLE_WORD.test(value)) &&
    normalize(value) !== bare &&
    // "ResetPassword..." under RESET_PASSWORD is a name; "SuperSecretPassword" under password is not.
    (bare === 'password' || !normalize(value).includes(bare))
  );
};

type Assignment = { name: string; severity: Finding['severity'] };

const assignedSecret = (line: string, file: string): Assignment | undefined => {
  const candidates = [
    ...[...line.matchAll(QUOTED)].map((m) => ({ name: m[1], value: m[3], quoted: true })),
    ...(UNQUOTED_FILES.test(file)
      ? [...line.matchAll(UNQUOTED)].map((m) => ({ name: m[1], value: m[2], quoted: false }))
      : []),
  ];
  const strong = candidates.find(({ name, value }) => SENSITIVE_NAME.test(name) && looksSecret(value));
  if (strong) return { name: strong.name, severity: 'fail' };
  const weak = candidates.find(({ name, value, quoted }) => looksPassword(name, value, quoted));
  return weak && { name: weak.name, severity: 'warn' };
};

export const secrets: Check = ({ root }) => {
  const findings: Finding[] = [];
  const { files, symlinks } = walk(root);
  let unread = 0;
  let ignored = 0;

  for (const file of files) {
    if (!SCANNED.test(file) || LOCKFILE.test(file)) continue;
    const content = readInside(root, file);
    if (content === undefined) {
      unread += 1;
      continue;
    }
    content.split('\n').forEach((line, index) => {
      const known = KNOWN.find(({ pattern }) => pattern.test(line));
      // The generic heuristic is costly and noisy on minified lines; known formats still run on them.
      const assigned = known || line.length > 5000 ? undefined : assignedSecret(line, file);
      if (!known && !assigned) return;
      if (line.includes(IGNORE_MARKER)) {
        ignored += 1;
        return;
      }
      // The matched value is deliberately never placed in the message.
      const message = known
        ? `${known.name} [value redacted]`
        : `${assigned!.severity === 'fail' ? 'High-entropy value' : 'Possible password'} assigned to "${assigned!.name}" [value redacted]`;
      findings.push({ severity: known?.severity ?? assigned!.severity, message, file, line: index + 1 });
    });
  }

  const notes = [
    unread ? `${unread} large/binary file(s) not scanned` : '',
    symlinks ? `${symlinks} symlink(s) not followed` : '',
    ignored ? `${ignored} finding(s) suppressed by ${IGNORE_MARKER}` : '',
  ].filter(Boolean);
  const outcome = fromFindings('secrets', 'Hardcoded secrets', findings, 'No known secret patterns found');
  return notes.length ? { ...outcome, reason: `${outcome.reason}; ${notes.join('; ')}` } : outcome;
};
