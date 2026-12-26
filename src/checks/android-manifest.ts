import { exists, readInside } from '../lib/files';
import { fromFindings, result } from '../lib/result';
import { parseXml } from '../lib/xml';
import type { Check, Finding } from '../types';

const ID = 'android-manifest';
const TITLE = 'Android manifest';
const MAIN = 'android/app/src/main';
const MANIFEST = `${MAIN}/AndroidManifest.xml`;
const COMPONENTS = ['activity', 'activity-alias', 'service', 'receiver', 'provider'];
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '10.0.2.2', '10.0.3.2']);

const isLauncher = (component: any): boolean =>
  (component['intent-filter'] ?? []).some((filter: any) =>
    (filter.category ?? []).some((c: any) => c['android:name'] === 'android.intent.category.LAUNCHER'),
  );

const componentFinding = (kind: string, component: any, appPermission: unknown): Finding | undefined => {
  const exported = component['android:exported'];
  const hasFilter = Boolean(component['intent-filter']);
  if (exported === 'false' || (exported === undefined && !hasFilter)) return undefined;
  const guarded =
    component['android:permission'] ??
    appPermission ??
    (kind === 'provider' && component['android:readPermission'] && component['android:writePermission']);
  if (guarded || isLauncher(component)) return undefined;
  const how = exported === undefined ? 'implicitly exported (intent-filter, no android:exported)' : 'exported';
  return {
    severity: kind === 'provider' ? 'fail' : 'warn',
    message: `${kind} ${component['android:name'] ?? '(unnamed)'} is ${how} with no permission guard`,
    file: MANIFEST,
  };
};

const networkConfig = (root: string, reference: string): Finding[] => {
  const file = `${MAIN}/res/xml/${reference.replace(/^@xml\//, '').replace(/[^\w]/g, '')}.xml`;
  const content = readInside(root, file);
  const config = content === undefined ? undefined : parseXml(content)?.['network-security-config']?.[0];
  if (config === undefined) {
    return [{ severity: 'warn', message: 'network_security_config is referenced but could not be read', file: MANIFEST }];
  }
  const findings: Finding[] = [];
  const warn = (severity: Finding['severity'], message: string) => findings.push({ severity, message, file });

  for (const base of config['base-config'] ?? []) {
    if (base.cleartextTrafficPermitted === 'true') warn('fail', 'base-config permits cleartext traffic');
    const userCa = (base['trust-anchors'] ?? []).some((anchors: any) =>
      (anchors.certificates ?? []).some((c: any) => c.src === 'user'),
    );
    if (userCa) warn('warn', 'base-config trusts user-installed CA certificates');
  }
  const visit = (domains: any[], inherited: boolean): void => {
    for (const entry of domains) {
      const permitted = entry.cleartextTrafficPermitted ? entry.cleartextTrafficPermitted === 'true' : inherited;
      const hosts = (entry.domain ?? []).map((d: any) => String(typeof d === 'string' ? d : d['#text']));
      const remote = hosts.filter((host: string) => !LOCAL_HOSTS.has(host));
      if (permitted && remote.length) warn('warn', `cleartext traffic permitted for ${remote.join(', ')}`);
      visit(entry['domain-config'] ?? [], permitted);
    }
  };
  visit(config['domain-config'] ?? [], false);
  return findings;
};

export const androidManifest: Check = ({ root }) => {
  if (!exists(root, MANIFEST)) {
    return result(ID, TITLE, 'skip', `No ${MANIFEST} (Expo CNG app? run \`expo prebuild\` to check the native output)`);
  }
  const content = readInside(root, MANIFEST);
  const manifest = content === undefined ? undefined : parseXml(content)?.manifest;
  const application = manifest?.application?.[0];
  if (!application) return result(ID, TITLE, 'warn', 'Manifest could not be parsed; nothing was verified');

  const findings: Finding[] = [];
  const add = (severity: Finding['severity'], message: string) =>
    findings.push({ severity, message, file: MANIFEST });

  if (application['android:debuggable'] === 'true') add('fail', 'android:debuggable="true"');
  if (application['android:usesCleartextTraffic'] === 'true') add('fail', 'android:usesCleartextTraffic="true"');
  // allowBackup defaults to true, so an absent attribute is just as permissive.
  if (application['android:allowBackup'] !== 'false' && !application['android:fullBackupContent']) {
    add('warn', 'backups allowed (allowBackup true or unset) with no android:fullBackupContent');
  }
  const reference = application['android:networkSecurityConfig'];
  if (reference) findings.push(...networkConfig(root, String(reference)));

  for (const kind of COMPONENTS) {
    for (const component of application[kind] ?? []) {
      const finding = componentFinding(kind, component, application['android:permission']);
      if (finding) findings.push(finding);
    }
  }
  return fromFindings(ID, TITLE, findings, 'No risky settings in the main manifest');
};
