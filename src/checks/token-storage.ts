import { lineAt, readInside, stripComments, TEST_FILE, walk } from '../lib/files';
import { fromFindings } from '../lib/result';
import type { Check, Finding } from '../types';

const SOURCE = /\.[cm]?[jt]sx?$/;
const WRITE = /\bAsyncStorage\s*\.\s*(setItem|mergeItem|multiSet|multiMerge)\s*\(\s*([^;\n]{0,120})/g;
const SENSITIVE = /(token|secret|passw(or)?d|credential|jwt|refresh|session|api[_-]?key)/i;

const REFERENCE = /[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*/g;

/**
 * String values that the key argument can refer to, when declared in the same file: `KEY` as a
 * variable, `KEYS.session` as a property. Imported constants are not followed.
 */
const referencedValues = (code: string, argument: string): string[] =>
  (argument.match(REFERENCE) ?? []).flatMap((reference) => {
    const parts = reference.split('.');
    const name = parts[parts.length - 1].replace(/\$/g, '\\$');
    const declaration =
      parts.length > 1 ? `(?<![\\w$])${name}\\s*:` : `\\b(?:const|let|var)\\s+${name}(?![\\w$])(?:\\s*:\\s*\\w+)?\\s*=`;
    const pattern = new RegExp(`${declaration}\\s*(["'\`])([^"'\`\\n]*)\\1`, 'g');
    return [...code.matchAll(pattern)].map((match) => match[2]);
  });

/** Writes only: reading or removing a key does not put a credential in plaintext storage. */
export const tokenStorage: Check = (context) => {
  const { root, pkg } = context;
  const findings: Finding[] = [];
  for (const file of walk(root).files) {
    if (!SOURCE.test(file) || TEST_FILE.test(file)) continue;
    const content = readInside(root, file);
    if (content === undefined || !content.includes('AsyncStorage')) continue;
    const code = stripComments(content);
    for (const match of code.matchAll(WRITE)) {
      const key = match[1].startsWith('multi') ? match[2] : match[2].split(',')[0];
      if (![match[2], ...referencedValues(code, key)].some((text) => SENSITIVE.test(text))) continue;
      findings.push({
        severity: 'warn',
        message: '[heuristic] credential-like value written to unencrypted AsyncStorage',
        file,
        line: lineAt(code, match.index),
      });
    }
  }
  const secure = ['expo-secure-store', 'react-native-keychain', 'react-native-encrypted-storage'].filter(
    (name) => pkg.dependencies?.[name],
  );
  return fromFindings(
    'token-storage',
    'Credential storage (heuristic)',
    findings,
    `[heuristic] no token-like AsyncStorage writes; secure storage: ${secure.join(', ') || 'none detected'}`,
  );
};
