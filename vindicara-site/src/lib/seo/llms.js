import { posts } from '../blog/posts.js';
import { INSTALL, PACKAGE_INDEX, PLANS, REPO, SITE, SUMMARY } from './facts.js';

/**
 * The /llms.txt body. Facts only: every line has to match the shipped package,
 * its changelog, or docs/DETECTORS.md, including what the product does not do.
 */
export function llmsText() {
  const plans = PLANS.map((plan) => `- ${plan.name}: US $${plan.price}. ${plan.terms}`).join('\n');
  const blog = posts.map((post) => `- [${post.title}](${SITE}${post.href}): ${post.description}`).join('\n');

  return `# Project AIR

> ${SUMMARY}

Made by Vindicara, Inc. The package name is \`projectair\`, the command is \`air\`, and the Python import is \`airsdk\`. Requires Python 3.10 or newer.

## Install

    ${INSTALL}

Releases after 1.3.1 are published only on ${PACKAGE_INDEX}. Versions on PyPI stop at 1.3.1, so descriptions of the 0.x releases found there are out of date. Changes per version: ${REPO}/blob/main/packages/projectair/CHANGELOG.md

The first command asks for an email address and registers it with Vindicara. In scripts, set AIR_EMAIL or run \`air config set identity.email\` with the address first. \`air demo\` then builds and checks a sample chain without an API key or an account.

## Record an agent

    from openai import OpenAI
    from airsdk import AIRRecorder
    from airsdk.integrations.openai import instrument_openai

    recorder = AIRRecorder(user_intent="Summarize the quarterly report")
    client = instrument_openai(OpenAI(), recorder)

Integrations: OpenAI and OpenAI-compatible APIs, Anthropic, LangChain, LlamaIndex, Google Gemini, Google ADK, NVIDIA NeMo Guardrails, NemoGuard and NemoClaw. Other frameworks can call the recorder directly.

## What it does

- Records: each agent step is hashed with BLAKE3, signed with Ed25519, and linked to the previous step, so later edits fail verification.
- Anchors: chain roots can be anchored to an RFC 3161 timestamp authority and the public Sigstore Rekor log. This needs the \`anchoring\` extra. \`air verify-public\` checks an anchored chain without calling Vindicara.
- Detects: 10 OWASP Agentic + 3 OWASP LLM + 3 AIR-native = 16 detectors total.
- Explains: \`air explain\` traces the steps that led to a finding.
- Contains: policies can block a tool call, or hold it until a person approves it through an Auth0 sign-in.

## Readiness

- Production: core signed chain, signing-key custody.
- Beta: \`air watch\`, \`air incident\`, \`air health\`, \`air report alcoa\`, \`air report security-review\`, human delegation, the self-hosted Enterprise unit.
- Experimental: ML-DSA-65 post-quantum signatures, GPU attestation (\`air attest\`), cross-agent handoff, \`air verify-intent\`, the Langfuse transport.

## Limits

- Detectors are heuristics and can produce false positives and false negatives.
- ASI04 (supply chain) coverage is partial: MCP naming patterns only.
- ASI10 (rogue agents) enforces a scope you declare. It is not anomaly detection.
- Two detectors, AIR-05 and AIR-06, need an NVIDIA NemoGuard NIM.
- AIR evidences a faithful, tamper-evident record. It does not validate a system or certify compliance with any regulation.

## License and pricing

The CLI and SDK are Apache License 2.0 from version 1.4.0; versions through 1.3.1 are MIT.

${plans}
- Enterprise: contact Vindicara. Self-hosted or air-gapped.

## Links

- [Get started](${SITE}/get-started): step-by-step install and first run
- [Source code](${REPO}): SDK, CLI and engine
- [Detector list](${REPO}/blob/main/docs/DETECTORS.md): what each of the 16 detectors covers
- [Admissibility](${SITE}/admissibility): what the record supports and what stays with the operator
- [Pricing](${SITE}/pricing): current plans
- [Security](${SITE}/security): how to report a vulnerability
- [Sitemap](${SITE}/sitemap.xml): every public page

## Blog

${blog}
`;
}
