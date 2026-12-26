import assert from 'node:assert/strict';
import { test } from 'node:test';
import { androidManifest } from '../src/checks/android-manifest';
import { expoConfig } from '../src/checks/expo-config';
import { iosConfig } from '../src/checks/ios-config';
import { MASVS_CHECKLIST } from '../src/checks/masvs';
import { tlsPinning } from '../src/checks/tls-pinning';
import { tokenStorage } from '../src/checks/token-storage';
import { atsFindings } from '../src/lib/ats';
import { createContext } from '../src/run';
import type { CheckResult } from '../src/types';
import { context, tempApp } from './helpers';

const messages = (result: CheckResult): string => result.findings.map((f) => f.message).join('\n');

test('android manifest: flags risky settings and unguarded components only', async () => {
  const outcome = await androidManifest(context('vulnerable-app'));
  const text = messages(outcome);
  assert.equal(outcome.status, 'fail');
  for (const expected of [/debuggable/, /usesCleartextTraffic/, /fullBackupContent/, /base-config permits/, /user-installed/,
    /api\.demo\.invalid/, /AdminActivity/, /DataProvider/, /LegacyReceiver is implicitly/]) {
    assert.match(text, expected);
  }
  assert.doesNotMatch(text, /MainActivity|GuardedService/);
  assert.equal((await androidManifest(context('clean-app'))).status, 'pass');
  assert.equal((await androidManifest(createContext(tempApp({})))).status, 'skip');
});

test('android manifest: unparseable is never a pass', async () => {
  const root = tempApp({ 'android/app/src/main/AndroidManifest.xml': '<manifest><application>' });
  assert.equal((await androidManifest(createContext(root))).status, 'warn');
});

test('ios: flags ATS and entitlements; missing ATS key is the secure default', async () => {
  const outcome = await iosConfig(context('vulnerable-app'));
  const text = messages(outcome);
  assert.equal(outcome.status, 'fail');
  for (const expected of [/NSAllowsArbitraryLoads/, /TLSv1\.0/, /get-task-allow/, /wildcard associated domain/]) {
    assert.match(text, expected);
  }
  assert.equal((await iosConfig(context('clean-app'))).status, 'pass');
});

test('ios: an app folder ending in "Test" is still checked', async () => {
  const plist = '<plist version="1.0"><dict><key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict></dict></plist>';
  assert.equal((await iosConfig(createContext(tempApp({ 'ios/SpeedTest/Info.plist': plist })))).status, 'fail');
});

test('ats: a present but weak dictionary is flagged even without NSAllowsArbitraryLoads', () => {
  const domain = (rules: object) => ({ NSExceptionDomains: { 'a.invalid': rules } });
  for (const weak of [
    { NSAllowsArbitraryLoadsInWebContent: true },
    { NSAllowsArbitraryLoads: 'YES' },
    domain({ NSExceptionAllowsInsecureHTTPLoads: true }),
    domain({ NSThirdPartyExceptionAllowsInsecureHTTPLoads: true }),
    domain({ NSTemporaryExceptionMinimumTLSVersion: 'TLSv1.0' }),
    domain({ NSTemporaryThirdPartyExceptionRequiresForwardSecrecy: false }),
  ]) {
    assert.equal(atsFindings(weak, 'Info.plist').length, 1, JSON.stringify(weak));
  }
  assert.equal(atsFindings({ NSAllowsArbitraryLoads: false, ...domain({ NSIncludesSubdomains: true }) }, 'x').length, 0);
});

test('expo dynamic config: weak ATS exceptions are matched', async () => {
  const app = tempApp(
    {
      'app.config.js': `module.exports = { ios: { infoPlist: { NSAppTransportSecurity: {
        NSAllowsArbitraryLoads: false,
        NSExceptionDomains: { 'a.invalid': {
          NSExceptionAllowsInsecureHTTPLoads: true,
          NSExceptionMinimumTLSVersion: 'TLSv1.1',
          NSThirdPartyExceptionRequiresForwardSecrecy: false,
          NSExceptionRequiresForwardSecrecy: true,
        } } } } } };`,
    },
    { expo: '52.0.0' },
  );
  const outcome = await expoConfig(createContext(app));
  assert.equal(outcome.status, 'warn');
  assert.deepEqual(outcome.findings.map((f) => f.line).sort(), [4, 5, 6]);
});

test('expo config: static and dynamic config, without executing it', async () => {
  const outcome = await expoConfig(context('vulnerable-app'));
  assert.equal(outcome.status, 'fail');
  assert.deepEqual(outcome.findings.map((f) => f.file).sort(), ['app.config.js', 'app.json']);
  assert.equal((await expoConfig(context('clean-app'))).status, 'skip');
});

test('token storage: warns on token writes, not on a clean app', async () => {
  const outcome = await tokenStorage(context('vulnerable-app'));
  assert.equal(outcome.status, 'warn');
  assert.equal(outcome.findings[0].line, 4);
  assert.match(outcome.reason, /heuristic/);
  assert.equal((await tokenStorage(context('clean-app'))).status, 'pass');
});

test('pinning: absence warns, library or native config passes, comments do not count', async () => {
  assert.equal((await tlsPinning(context('vulnerable-app'))).status, 'warn');
  assert.equal((await tlsPinning(context('clean-app'))).status, 'pass');
  const file = 'android/app/src/main/java/a/Http.kt';
  const commented = tempApp({ [file]: '// CertificatePinner.Builder()' });
  const real = tempApp({ [file]: 'val pinner = CertificatePinner.Builder().build()' });
  assert.equal((await tlsPinning(createContext(commented))).status, 'warn');
  assert.equal((await tlsPinning(createContext(real))).status, 'pass');
});

test('masvs checklist covers storage, network and auth', () => {
  for (const area of ['STORAGE', 'NETWORK', 'AUTH']) assert.ok(MASVS_CHECKLIST.some(({ id }) => id.includes(area)));
});
