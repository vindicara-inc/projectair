// Live map data, keyless. Visitor locations come from the in-memory visitor
// store (server-side offline IP lookup, no Google, no API key). Installs come
// live from the public PyPI download dataset (see $lib/server/installs.js).
// Fails soft: an empty map and no count if a source is missing.
import { json } from '@sveltejs/kit';
import { snapshot } from '$lib/server/visitors.js';
import { installStats } from '$lib/server/installs.js';

export const prerender = false;

export async function GET({ setHeaders }) {
  setHeaders({ 'cache-control': 'public, max-age=30' });
  /** @type {{ active: any[], footprint: any[], mode: string }} */
  let map = { active: [], footprint: [], mode: 'visitors' };
  try { map = snapshot(); } catch (e) { map = { active: [], footprint: [], mode: 'error' }; }
  const stats = await installStats();
  return json({
    ...map,
    installers: stats?.countries ?? [],
    installerMax: stats?.max ?? 1,
    installsMonth: stats ? stats.total : null,
    installsFrom: stats?.from ?? null,
    installsTo: stats?.to ?? null
  });
}
