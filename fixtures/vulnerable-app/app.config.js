// NSAllowsArbitraryLoads: false  (comment, must be ignored)
throw new Error('the tool must never execute this file');
module.exports = { expo: { ios: { infoPlist: { NSAppTransportSecurity: { NSAllowsArbitraryLoads: true } } } } };
