import type { CheckResult, Finding, Status } from '../types';

export const fromFindings = (
  id: string,
  title: string,
  findings: Finding[],
  passReason: string,
): CheckResult => {
  if (findings.length === 0) return { id, title, status: 'pass', reason: passReason, findings };
  const failures = findings.filter((finding) => finding.severity === 'fail');
  const lead = failures[0] ?? findings[0];
  const more = findings.length > 1 ? ` (+${findings.length - 1} more)` : '';
  return {
    id,
    title,
    status: failures.length > 0 ? 'fail' : 'warn',
    reason: `${lead.message}${more}`,
    findings,
  };
};

export const result = (id: string, title: string, status: Status, reason: string): CheckResult => ({
  id,
  title,
  status,
  reason,
  findings: [],
});
