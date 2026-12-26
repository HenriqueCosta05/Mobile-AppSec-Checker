import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { dependencies, parseAudit } from '../src/checks/dependencies';
import { createContext } from '../src/run';
import type { Runner } from '../src/types';
import { context, tempApp } from './helpers';

const report = (counts: object): Runner => async () => ({
  code: 1,
  stdout: JSON.stringify({ metadata: { vulnerabilities: counts } }),
});
const audit = (run: Runner) => dependencies(context('vulnerable-app', { run }));

test('fails on high, warns on moderate only, passes on none', async () => {
  assert.equal((await audit(report({ high: 1 }))).status, 'fail');
  assert.equal((await audit(report({ moderate: 2 }))).status, 'warn');
  assert.equal((await audit(report({}))).status, 'pass');
});

test('never treats an error or garbage output as clean', async () => {
  for (const stdout of ['', 'oops', JSON.stringify({ error: { code: 'ENOAUDIT' } })]) {
    const outcome = await audit(async () => ({ code: 1, stdout }));
    assert.equal(outcome.status, 'warn');
    assert.match(outcome.reason, /did NOT run/);
  }
});

test('parses yarn classic and berry output', () => {
  const classic = JSON.stringify({ type: 'auditSummary', data: { vulnerabilities: { critical: 2 } } });
  assert.equal(parseAudit('yarn', { code: 16, stdout: classic })?.critical, 2);
  const berry = JSON.stringify({ value: 'pkg', children: { Severity: 'high' } });
  assert.equal(parseAudit('yarn-berry', { code: 1, stdout: berry })?.high, 1);
  assert.equal(parseAudit('yarn-berry', { code: 1, stdout: '' }), undefined);
});

test('audits a copy, without project config that could execute or redirect', async () => {
  const root = tempApp({
    'yarn.lock': '# yarn lockfile v1\n',
    '.yarnrc.yml': 'yarnPath: ./evil.cjs\n',
    '.npmrc': 'registry=http://evil.invalid\n',
  });
  let seen: string[] = [];
  let where = '';
  await dependencies(
    createContext(root, {
      run: async (_command, _args, cwd) => {
        seen = fs.readdirSync(cwd).sort();
        where = cwd;
        return { code: 0, stdout: '' };
      },
    }),
  );
  assert.deepEqual(seen, ['package.json', 'yarn.lock']);
  assert.notEqual(path.resolve(where), path.resolve(root));
  assert.equal(fs.existsSync(where), false);
});

test('warns without a lockfile and skips on request', async () => {
  assert.equal((await dependencies(createContext(tempApp({})))).status, 'warn');
  assert.equal((await dependencies(context('vulnerable-app', { skipAudit: true }))).status, 'skip');
});
