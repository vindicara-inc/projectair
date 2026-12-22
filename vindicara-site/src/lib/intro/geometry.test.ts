import { describe, expect, it } from 'vitest';
import { arc, landLattice, shortestTurn, toVec } from './geometry.js';

describe('globe geometry', () => {
  it('places known coordinates on the unit sphere', () => {
    const close = (v: number[], want: number[]) => want.forEach((n, i) => expect(v[i]).toBeCloseTo(n));
    close(toVec(0, 0), [1, 0, 0]);
    close(toVec(90, 0), [0, 1, 0]);
    close(toVec(0, 90), [0, 0, 1]);
  });

  it('starts and ends arcs on the surface and lifts the middle', () => {
    const a = toVec(-122, 37), b = toVec(-74, 40);
    const points = arc(a, b);
    expect(Math.hypot(...points[0])).toBeCloseTo(1);
    expect(Math.hypot(...points[points.length - 1])).toBeCloseTo(1);
    points[points.length - 1].forEach((v, i) => expect(v).toBeCloseTo(b[i]));
    expect(Math.hypot(...points[24])).toBeGreaterThan(1);
  });

  it('spaces dots evenly instead of crowding the poles', () => {
    const near = (lat: number) => landLattice((_, l) => Math.abs(l - lat) < 1, 2).length;
    expect(near(60) / near(0)).toBeCloseTo(0.5, 1);
  });

  it('turns the short way around the date line', () => {
    expect(shortestTurn(170, -170)).toBe(20);
    expect(shortestTurn(-170, 170)).toBe(-20);
  });
});
