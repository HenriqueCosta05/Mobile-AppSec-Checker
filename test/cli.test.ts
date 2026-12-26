import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fixture, REPO, tempApp } from './helpers';

const cli = (...args: string[]) =>
  spawnSync(process.execPath, [path.join(REPO, 'bin/mobile-appsec-checker.js'), ...args], { encoding: 'utf8' });

const snapshot = (root: string): string =>
  (fs.readdirSync(root, { recursive: true }) as string[])
    .sort()
    .map((file) => {
      const full = path.join(root, file);
      return fs.statSync(full).isFile() ? file + createHash('sha256').update(fs.readFileSync(full)).digest('hex') : file;
    })
    .join('\n');

test('JSON report, exit 1 on failures, target left untouched', () => {
  const before = snapshot(fixture('vulnerable-app'));
  const run = cli(fixture('vulnerable-app'), '--json', '--skip-audit');
  assert.equal(run.status, 1, run.stderr);
  const report = JSON.parse(run.stdout);
  assert.equal(report.results.length, 8);
  assert.ok(!run.stdout.includes('AKIAFAKE'));
  assert.equal(snapshot(fixture('vulnerable-app')), before);
});

test('clean app exits 0, with table and checklist', () => {
  const run = cli(fixture('clean-app'), '--skip-audit', '--strict');
  assert.equal(run.status, 0, run.stdout + run.stderr);
  assert.match(run.stdout, /STATUS\| CHECK/);
  assert.match(run.stdout, /MASVS-AUTH-1/);
});

test('usage errors exit 2 instead of reporting a clean result', () => {
  assert.equal(cli().status, 2);
  assert.equal(cli('--nope').status, 2);
  assert.equal(cli('/does/not/exist').status, 2);
  assert.equal(cli(tempApp({}, { lodash: '1.0.0' })).status, 2);
  assert.equal(cli('--help').status, 0);
});
