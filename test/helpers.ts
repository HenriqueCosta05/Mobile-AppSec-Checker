import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createContext } from '../src/run';
import type { Context } from '../src/types';

// Tests run from dist-test/test.
export const REPO = path.resolve(__dirname, '../..');
export const fixture = (name: string): string => path.join(REPO, 'fixtures', name);
export const context = (name: string, options: Partial<Context> = {}): Context => createContext(fixture(name), options);

export const tempApp = (files: Record<string, string>, dependencies: object = { 'react-native': '0.76.0' }): string => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mobile-appsec-test-'));
  for (const [file, content] of Object.entries({ 'package.json': JSON.stringify({ dependencies }), ...files })) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), content);
  }
  return root;
};
