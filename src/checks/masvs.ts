/** Manual items: nothing here is verified by the tool. */
export const MASVS_CHECKLIST: { id: string; item: string }[] = [
  { id: 'MASVS-STORAGE-1', item: 'Tokens and PII live in Keychain/Keystore-backed storage, not files, SQLite or AsyncStorage in plaintext.' },
  { id: 'MASVS-STORAGE-2', item: 'No sensitive data leaks through logs, analytics, crash reports, backups, clipboard or app-switcher screenshots.' },
  { id: 'MASVS-NETWORK-1', item: 'All traffic uses TLS; certificate validation is never disabled in native code or JS networking libraries.' },
  { id: 'MASVS-NETWORK-2', item: 'Decide whether to pin; if pinning, ship backup pins and a rotation plan, and test it on a real device.' },
  { id: 'MASVS-AUTH-1', item: 'The server enforces authentication and authorization; client-side checks are not trusted.' },
  { id: 'MASVS-AUTH-2', item: 'Local biometric/PIN unlock is bound to a Keychain/Keystore key, not just a boolean in JS.' },
  { id: 'MASVS-AUTH-3', item: 'Sensitive operations require step-up authentication; tokens expire and are revocable on logout.' },
];
