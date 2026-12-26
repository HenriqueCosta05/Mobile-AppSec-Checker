import assert from 'node:assert/strict';
import { test } from 'node:test';
import { secrets } from '../src/checks/secrets';
import { createContext } from '../src/run';
import { context, tempApp } from './helpers';

const FAKE = 'AKIAFAKEFAKEFAKEFAKE';

test('flags known formats and generic assignments with file:line, redacted', async () => {
  const outcome = await secrets(context('vulnerable-app'));
  assert.equal(outcome.status, 'fail');
  assert.deepEqual(
    outcome.findings.map((f) => `${f.file}:${f.line}`).sort(),
    ['.env:1', 'src/config.ts:2', 'src/config.ts:3'],
  );
  const serialized = JSON.stringify(outcome);
  for (const value of [FAKE, 'fk9Qz2Lm', 'Zx81kQpL']) assert.ok(!serialized.includes(value));
});

test('ignores storage key names and env references', async () => {
  assert.equal((await secrets(context('clean-app'))).status, 'pass');
});

test('scans outside src/, skips node_modules, honours the ignore marker', async () => {
  const header = ['-----BEGIN', 'PRIVATE KEY-----'].join(' ');
  const root = tempApp({
    'App.tsx': `const k = '${FAKE}';`,
    'keys.json': JSON.stringify({ pem: header }),
    'node_modules/x/index.js': `const k = '${FAKE}';`,
    'min.json': JSON.stringify({ pad: 'a'.repeat(6000), k: FAKE }),
    'constants/a.ts': `const k = '${FAKE}'; // mobile-appsec-ignore`,
  });
  const outcome = await secrets(createContext(root));
  assert.deepEqual(outcome.findings.map((f) => f.file).sort(), ['App.tsx', 'keys.json', 'min.json']);
  assert.match(outcome.reason, /1 finding\(s\) suppressed/);
});
