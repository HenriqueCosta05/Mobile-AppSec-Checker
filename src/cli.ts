import { parseArgs } from 'node:util';
import { renderJson, renderText, summarize } from './report';
import { createContext, runChecks, UsageError } from './run';

const HELP = `Usage: mobile-appsec-checker <path-to-rn-or-expo-app> [options]

Static, read-only security checks for React Native / Expo apps you own.

Options:
  --json        Print the report as JSON
  --strict      Exit 1 on warnings too (including an audit that could not run)
  --skip-audit  Do not run the dependency audit (the only step that uses the network)
  --prod        Audit production dependencies only
  -h, --help    Show this help

Exit codes: 0 no failures, 1 failures found, 2 usage error`;

export const main = async (argv: string[]): Promise<number> => {
  try {
    const { values, positionals } = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        json: { type: 'boolean' },
        strict: { type: 'boolean' },
        'skip-audit': { type: 'boolean' },
        prod: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
    });
    if (values.help) {
      console.log(HELP);
      return 0;
    }
    if (positionals.length !== 1) throw new UsageError('Expected exactly one project path');

    const context = createContext(positionals[0], { skipAudit: values['skip-audit'], prodOnly: values.prod });
    const results = await runChecks(context);
    console.log(values.json ? renderJson(context.root, results) : renderText(context.root, results));
    const { fail, warn } = summarize(results);
    return fail > 0 || (values.strict && warn > 0) ? 1 : 0;
  } catch (error) {
    if (error instanceof UsageError || (error as NodeJS.ErrnoException).code?.startsWith('ERR_PARSE_ARGS')) {
      console.error(`${(error as Error).message}\n\n${HELP}`);
      return 2;
    }
    throw error;
  }
};
