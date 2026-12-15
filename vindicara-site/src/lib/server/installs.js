// Real downloads of projectair from PyPI over the last 30 complete days, by
// country, read live from ClickHouse's public PyPI dataset (built from the
// same PyPI download logs that feed BigQuery's public pypi dataset).
//
// Only package installers count: pip, uv, poetry, pdm, pipenv. Mirrors
// (bandersnatch), browsers and unidentified clients are left out; they are
// most of the raw download total. CI jobs and scanners that use pip still
// count, so this is downloads by installers, not distinct people.
//
// Not counted: releases from 1.4.0 on install from packages.vindicara.io,
// which has no download logging yet, so this undercounts real use.
import { COUNTRY_CENTROIDS } from './countryCentroids.js';

const ENDPOINT = 'https://sql-clickhouse.clickhouse.com/?user=demo';
const TTL_MS = 60 * 60 * 1000; // the dataset updates daily; an hour is plenty
const TIMEOUT_MS = 8000;
const RETRY_MS = 5 * 60 * 1000; // after a failure, do not stall every request on the source

const QUERY = `
SELECT country_code AS code, sum(count) AS installs,
       toString(today() - 30) AS from, toString(today() - 1) AS to
FROM pypi.pypi_downloads_per_day_by_version_by_installer_by_type_by_country
WHERE project = 'projectair'
  AND date >= today() - 30 AND date < today()
  AND installer IN ('pip', 'uv', 'poetry', 'pdm', 'pipenv')
GROUP BY code
ORDER BY installs DESC
FORMAT JSONEachRow`;

/**
 * @typedef {{ code: string, lon: number, lat: number, installs: number }} Installer
 * @typedef {{ total: number, max: number, from: string, to: string, countries: Installer[] }} InstallStats
 */

/** @type {{ at: number, stats: InstallStats | null }} */
let cache = { at: 0, stats: null };
let retryAt = 0;
/** @type {Promise<void> | null} */
let inflight = null;
const WAIT_MS = 1500; // the most a request waits on a refresh before answering

/** @param {string} body @returns {InstallStats} */
function parse(body) {
  const rows = body.trim() ? body.trim().split('\n').map((l) => JSON.parse(l)) : [];
  let total = 0;
  /** @type {Installer[]} */
  const countries = [];
  for (const r of rows) {
    const installs = Number(r.installs);
    if (!Number.isFinite(installs) || installs <= 0) continue;
    total += installs;
    const ll = COUNTRY_CENTROIDS[r.code];
    if (ll) countries.push({ code: r.code, lon: ll[0], lat: ll[1], installs });
  }
  const max = countries.reduce((m, c) => Math.max(m, c.installs), 1);
  return { total, max, from: rows[0]?.from ?? '', to: rows[0]?.to ?? '', countries };
}

async function refresh() {
  try {
    const res = await fetch(ENDPOINT, {
      method: 'POST',
      body: QUERY,
      signal: AbortSignal.timeout(TIMEOUT_MS)
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    cache = { at: Date.now(), stats: parse(await res.text()) };
  } catch (_) {
    retryAt = Date.now() + RETRY_MS; // keep the last good result
  }
}

/**
 * Live download stats, cached for an hour. A stale or empty cache starts one
 * shared refresh; the caller waits at most WAIT_MS for it, so a slow source
 * never holds up the map. Returns the last good result, or null if the
 * source has not answered yet.
 * @returns {Promise<InstallStats | null>}
 */
export async function installStats() {
  const now = Date.now();
  if (cache.stats && now - cache.at < TTL_MS) return cache.stats;
  if (now < retryAt) return cache.stats;
  if (!inflight) inflight = refresh().finally(() => { inflight = null; });
  await Promise.race([inflight, new Promise((r) => setTimeout(r, WAIT_MS))]);
  return cache.stats;
}

export { parse as parseInstallRows };
