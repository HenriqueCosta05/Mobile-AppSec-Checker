#!/usr/bin/env node
require('../dist/cli.js')
  .main(process.argv.slice(2))
  .then((code) => { process.exitCode = code; })
  .catch((error) => {
    process.stderr.write(`rn-appsec-checkup: ${error && error.name ? error.name : 'unexpected error'}\n`);
    process.exitCode = 2;
  });
