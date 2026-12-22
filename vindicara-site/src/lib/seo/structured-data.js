import { INSTALL, LICENSE_URL, PLANS, REPO, SITE, SUMMARY } from './facts.js';

const ORGANIZATION_ID = `${SITE}/#organization`;

export const organization = {
  '@context': 'https://schema.org',
  '@type': 'Organization',
  '@id': ORGANIZATION_ID,
  name: 'Vindicara',
  legalName: 'Vindicara, Inc.',
  url: SITE,
  logo: `${SITE}/logo-300.png`,
  email: 'support@vindicara.io',
  founder: { '@type': 'Person', name: 'Kevin Minn' },
  sameAs: ['https://github.com/vindicara-inc']
};

export const softwareApplication = {
  '@context': 'https://schema.org',
  '@type': 'SoftwareApplication',
  '@id': `${SITE}/#project-air`,
  name: 'Project AIR',
  alternateName: ['projectair', 'airsdk', 'AIR SDK'],
  description: SUMMARY,
  url: `${SITE}/home`,
  applicationCategory: 'SecurityApplication',
  operatingSystem: 'macOS, Windows, Linux',
  softwareRequirements: 'Python 3.10 or newer',
  installUrl: `${SITE}/get-started`,
  license: LICENSE_URL,
  sameAs: [REPO],
  publisher: { '@id': ORGANIZATION_ID },
  releaseNotes: `${REPO}/blob/main/packages/projectair/CHANGELOG.md`,
  featureList: [
    'Signed, hash-chained record of each agent step (BLAKE3 and Ed25519)',
    '16 detectors: 10 OWASP Agentic, 3 OWASP LLM, 3 AIR-native',
    'Anchoring to RFC 3161 timestamps and the public Sigstore Rekor log',
    'Causal explanation of a finding',
    'Policy blocks and human step-up approval',
    `Install: ${INSTALL}`
  ],
  offers: PLANS.map((plan) => ({
    '@type': 'Offer',
    name: plan.name,
    price: plan.price,
    priceCurrency: 'USD',
    description: plan.terms,
    url: `${SITE}/pricing`
  }))
};

/**
 * A JSON-LD script element for {@html}. "<" is escaped so no value can close
 * the element early.
 * @param {object} data
 */
export function jsonLd(data) {
  const json = JSON.stringify(data).replace(/</g, '\\u003c');
  return `<script type="application/ld+json">${json}</` + 'script>';
}
