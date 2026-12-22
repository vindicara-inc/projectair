// Product facts shared by /llms.txt and the JSON-LD blocks, so the surfaces
// machines read cannot drift from each other. Prices mirror
// routes/pricing/+page.svelte; the install command mirrors airsdk/_install.py.
export const SITE = 'https://vindicara.io';
export const REPO = 'https://github.com/vindicara-inc/projectair';
export const PACKAGE_INDEX = 'https://packages.vindicara.io/';
export const INSTALL = `pip install projectair --index-url ${PACKAGE_INDEX}simple/`;
export const LICENSE_URL = 'https://www.apache.org/licenses/LICENSE-2.0';
export const SUMMARY =
  'Project AIR is an open-source Python SDK and command-line tool that records what an AI agent did as a signed, hash-chained, independently verifiable log, and checks that log for security problems.';
export const PLANS = [
  { name: 'Free', price: '0', terms: 'The open-source CLI and SDK on your own machine.' },
  { name: 'Pro', price: '30', terms: 'Per month, single seat. Hosted FlightDeck console, anchoring, and evidence packs.' },
  { name: 'Team', price: '599', terms: 'Per month base: 5 seats and 250,000 signed actions, with usage charges above that.' }
];
