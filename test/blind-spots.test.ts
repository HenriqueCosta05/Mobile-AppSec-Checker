import assert from 'node:assert/strict';
import { test } from 'node:test';
import { secrets } from '../src/checks/secrets';
import { tokenStorage } from '../src/checks/token-storage';
import { createContext, runChecks } from '../src/run';
import { tempApp } from './helpers';

const lines = (findings: { line?: number }[]) => findings.map((f) => f.line);

test('secrets: a password literal without digits is warned about', async () => {
  const root = tempApp({ 'src/a.ts': 'const password = "SuperSecretPassword";\nconst cfg = { dbPassword: "correct-horse-battery" };' });
  const outcome = await secrets(createContext(root));
  assert.equal(outcome.status, 'warn');
  assert.deepEqual(lines(outcome.findings), [1, 2]);
  assert.ok(!JSON.stringify(outcome).includes('SuperSecretPassword'));
});

test('secrets: labels, field names and route names next to "password" are not flagged', async () => {
  const root = tempApp({
    'src/a.ts': [
      'const password = "Password";',
      'const schema = { password: "Required" };',
      'const ROUTES = { RESET_PASSWORD: "ResetPasswordScreen" };',
      'const f = { confirmPassword: "confirmPassword" };',
      'const PASSWORD_KEY = "userPasswordKey";',
      'const t = { password: "Enter your password" };',
      'const s = { newPassword: "new-password" };',
    ].join('\n'),
  });
  assert.deepEqual((await secrets(createContext(root))).findings, []);
});

test('token storage: a key held in a constant or object is resolved', async () => {
  const root = tempApp({
    'src/a.ts': [
      "const KEY = 'auth_token';",
      "const KEYS = { session: 'refresh_token' } as const;",
      'AsyncStorage.setItem(KEY, value);',
      'AsyncStorage.setItem(KEYS.session, value);',
      'AsyncStorage.multiSet([[KEY, value]]);',
    ].join('\n'),
  });
  assert.deepEqual(lines((await tokenStorage(createContext(root))).findings), [3, 4, 5]);
});

test('token storage: a harmless constant key is not flagged', async () => {
  const root = tempApp({ 'src/a.ts': "const KEY = 'theme';\nconst OTHER = 'auth_token';\nAsyncStorage.setItem(KEY, value);" });
  assert.equal((await tokenStorage(createContext(root))).status, 'pass');
});

const tls = async (files: Record<string, string>) => {
  const results = await runChecks(createContext(tempApp(files), { skipAudit: true }));
  return results.find((r) => r.id === 'tls-validation');
};

test('tls validation: disabled certificate checks fail', async () => {
  const outcome = await tls({
    'src/a.ts': [
      'const agent = { rejectUnauthorized: false };',
      "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
      'RNBlobUtil.config({ trusty: true });',
      "fetch(url, { disableAllSecurity: true });",
    ].join('\n'),
  });
  assert.equal(outcome?.status, 'fail');
  assert.deepEqual(lines(outcome!.findings), [1, 2, 3, 4]);
});

test('tls validation: comments, tests, safe values and suppressions pass', async () => {
  const outcome = await tls({
    'src/a.ts': [
      '// rejectUnauthorized: false',
      'const agent = { rejectUnauthorized: true };',
      'const dev = { rejectUnauthorized: false }; // mobile-appsec-ignore',
    ].join('\n'),
    'src/a.test.ts': 'const agent = { rejectUnauthorized: false };',
  });
  assert.equal(outcome?.status, 'pass');
  assert.match(outcome!.reason, /1 finding\(s\) suppressed/);
});
