import { describe, expect, it } from 'vitest';
import { parseInstallRows } from './installs.js';

const row = (code: string, installs: number | string) =>
  JSON.stringify({ code, installs: String(installs), from: '2026-11-14', to: '2026-12-13' });

describe('parseInstallRows', () => {
  it('totals every country and places the ones on the map', () => {
    const stats = parseInstallRows([row('US', 65), row('DE', 3), row('GI', 2)].join('\n'));
    expect(stats.total).toBe(70);
    expect(stats.countries.map((c) => c.code)).toEqual(['US', 'DE']);
    expect(stats.max).toBe(65);
    expect(stats.from).toBe('2026-11-14');
    expect(stats.to).toBe('2026-12-13');
  });

  it('reads an empty result as zero installs, not missing data', () => {
    const stats = parseInstallRows('');
    expect(stats.total).toBe(0);
    expect(stats.countries).toEqual([]);
  });

  it('skips rows without a positive count', () => {
    const stats = parseInstallRows([row('US', 0), row('FR', 'x'), row('JP', 4)].join('\n'));
    expect(stats.total).toBe(4);
    expect(stats.countries).toHaveLength(1);
  });
});
