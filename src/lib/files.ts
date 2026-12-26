import fs from 'node:fs';
import path from 'node:path';

const MAX_BYTES = 1024 * 1024;

export const IGNORE_MARKER = 'mobile-appsec-ignore';
export const TEST_FILE = /(^|\/)(__tests__|__mocks__)\/|\.(test|spec)\.[cm]?[jt]sx?$|(^|\/)jest\./;

const ALWAYS_SKIPPED = new Set(['node_modules', '.git', 'Pods']);
const GENERATED = new Set(['build', 'dist', '.gradle', '.expo', '.cxx', 'coverage', 'DerivedData']);

const isGeneratedDir = (name: string, parent: string): boolean =>
  GENERATED.has(name) && (parent === '' || /^(android|ios)(\/|$)/.test(parent));

export type Walk = { files: string[]; symlinks: number };

/** Lists files as root-relative POSIX paths. Symlinks are never followed. */
export const walk = (root: string): Walk => {
  const files: string[] = [];
  let symlinks = 0;
  const visit = (relative: string): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(path.join(root, relative), { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const child = relative ? `${relative}/${entry.name}` : entry.name;
      if (ALWAYS_SKIPPED.has(entry.name)) continue;
      if (entry.isSymbolicLink()) symlinks += 1;
      else if (entry.isDirectory()) {
        if (!isGeneratedDir(entry.name, relative)) visit(child);
      } else if (entry.isFile()) files.push(child);
    }
  };
  visit('');
  return { files: files.sort(), symlinks };
};

/**
 * Reads a text file only if it resolves inside the project root.
 * Returns undefined when missing, outside the root, oversized or binary.
 */
export const readInside = (root: string, relative: string): string | undefined => {
  try {
    const realRoot = fs.realpathSync(root);
    const real = fs.realpathSync(path.join(root, relative));
    if (!real.startsWith(realRoot + path.sep)) return undefined;
    const stat = fs.statSync(real);
    if (!stat.isFile() || stat.size > MAX_BYTES) return undefined;
    const content = fs.readFileSync(real, 'utf8');
    return content.includes('\u0000') ? undefined : content;
  } catch {
    return undefined;
  }
};

export const exists = (root: string, relative: string): boolean =>
  fs.existsSync(path.join(root, relative));

/** Blanks out comments while keeping line numbers. Good enough for heuristics, not a parser. */
export const stripComments = (source: string): string =>
  source.replace(
    /("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|\/\*[\s\S]*?\*\/|\/\/[^\n]*/g,
    (match, literal: string | undefined) => literal ?? match.replace(/[^\n]/g, ' '),
  );

export const lineAt = (source: string, index: number): number =>
  source.slice(0, index).split('\n').length;
