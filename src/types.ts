export type Status = 'pass' | 'warn' | 'fail' | 'skip';

export type Finding = {
  severity: 'warn' | 'fail';
  message: string;
  file?: string;
  line?: number;
};

export type CheckResult = {
  id: string;
  title: string;
  status: Status;
  reason: string;
  findings: Finding[];
};

export type PackageJson = {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  packageManager?: string;
  devEngines?: unknown;
  [key: string]: unknown;
};

export type CommandResult = {
  code: number | null;
  stdout: string;
  /** Set when the process could not be spawned or was killed. */
  error?: string;
};

export type Runner = (command: string, args: string[], cwd: string) => Promise<CommandResult>;

export type Context = {
  root: string;
  pkg: PackageJson;
  skipAudit: boolean;
  prodOnly: boolean;
  run: Runner;
};

export type Check = (context: Context) => CheckResult | Promise<CheckResult>;
