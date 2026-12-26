import { lineAt, readInside, stripComments, walk } from '../lib/files';
import { fromFindings } from '../lib/result';
import type { Check, Finding } from '../types';

const SOURCE = /\.[cm]?[jt]sx?$/;
const TEST_FILE = /(^|\/)(__tests__|__mocks__)\/|\.(test|spec)\.[cm]?[jt]sx?$|(^|\/)jest\./;
const WRITE = /\bAsyncStorage\s*\.\s*(setItem|mergeItem|multiSet|multiMerge)\s*\(\s*([^;\n]{0,120})/g;
const SENSITIVE = /(token|secret|passw(or)?d|credential|jwt|refresh|session|api[_-]?key)/i;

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
      if (!SENSITIVE.test(match[2])) continue;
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
