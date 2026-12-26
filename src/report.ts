import { MASVS_CHECKLIST } from './checks/masvs';
import type { CheckResult, Status } from './types';

export const summarize = (results: CheckResult[]): Record<Status, number> => {
  const summary = { pass: 0, warn: 0, fail: 0, skip: 0 };
  for (const { status } of results) summary[status] += 1;
  return summary;
};

/** File and component names come from the target and must not inject terminal or CI commands. */
const clean = (text: string): string => text.replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');

export const renderJson = (target: string, results: CheckResult[]): string =>
  JSON.stringify({ target, summary: summarize(results), results, manualChecklist: MASVS_CHECKLIST }, null, 2);

export const renderText = (target: string, results: CheckResult[]): string => {
  const width = Math.max(...results.map((r) => r.title.length));
  const rule = `${'-'.repeat(6)}+-${'-'.repeat(width)}-+-${'-'.repeat(40)}`;
  const lines = [
    `mobile-appsec-checker: ${clean(target)}`,
    '',
    `STATUS| ${'CHECK'.padEnd(width)} | REASON`,
    rule,
    ...results.map((r) => `${r.status.toUpperCase().padEnd(6)}| ${r.title.padEnd(width)} | ${clean(r.reason)}`),
  ];

  const detailed = results.filter((r) => r.findings.length > 0);
  if (detailed.length) lines.push('', 'Findings:');
  for (const r of detailed) {
    lines.push(`  ${r.title}`);
    for (const f of r.findings) {
      const where = f.file ? `${f.file}${f.line ? `:${f.line}` : ''}  ` : '';
      lines.push(`    [${f.severity}] ${clean(where + f.message)}`);
    }
  }

  const s = summarize(results);
  lines.push('', `Summary: ${s.fail} fail, ${s.warn} warn, ${s.pass} pass, ${s.skip} skipped`);
  lines.push('', 'Manual checklist (OWASP MASVS) - NOT verified by this tool:');
  lines.push(...MASVS_CHECKLIST.map(({ id, item }) => `  [ ] ${id}: ${item}`));
  return lines.join('\n');
};
