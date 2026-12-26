import { readInside, stripComments, walk } from '../lib/files';
import { result } from '../lib/result';
import type { Check } from '../types';

const ID = 'tls-pinning';
const TITLE = 'TLS certificate pinning';

const LIBRARIES = [
  'react-native-ssl-pinning',
  'react-native-cert-pinner',
  'react-native-ssl-public-key-pinning',
  'react-native-pinch',
  'react-native-trustkit',
];

const NATIVE: [string, RegExp, RegExp][] = [
  ['TrustKit (Podfile)', /(^|\/)Podfile$/, /^\s*pod\s+['"]TrustKit['"]/m],
  ['TrustKit / NSPinnedDomains (plist)', /^ios\/.*Info\.plist$/, /<key>(TSKConfiguration|NSPinnedDomains)<\/key>/],
  ['OkHttp CertificatePinner', /^android\/.*\.(java|kt)$/, /CertificatePinner\s*(\.\s*Builder|\(\))/],
  ['network_security_config pin-set', /^android\/.*res\/xml\/[^/]+\.xml$/, /<pin-set[\s>]/],
];

export const tlsPinning: Check = ({ root, pkg }) => {
  const found: string[] = LIBRARIES.filter((name) => pkg.dependencies?.[name]);
  for (const file of walk(root).files) {
    for (const [label, path, pattern] of NATIVE) {
      if (found.includes(label) || !path.test(file)) continue;
      let content = readInside(root, file) ?? '';
      if (/\.(java|kt)$/.test(file)) content = stripComments(content);
      else if (/\.(xml|plist)$/.test(file)) content = content.replace(/<!--[\s\S]*?-->/g, '');
      if (pattern.test(content)) found.push(label);
    }
  }
  return found.length
    ? result(ID, TITLE, 'pass', `Detected ${found.join(', ')} (presence only; pins and coverage not verified)`)
    : result(ID, TITLE, 'warn', 'No pinning detected (a judgement call, not universally required)');
};
