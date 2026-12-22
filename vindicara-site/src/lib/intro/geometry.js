// Pure geometry for the homepage globe: unit vectors, great-circle arcs, and
// the land lattice. No DOM, so it is testable.

/** @typedef {[number, number, number]} Vec3 */

const RAD = Math.PI / 180;

/**
 * Unit vector for a longitude / latitude in degrees.
 * @param {number} lon
 * @param {number} lat
 * @returns {Vec3}
 */
export function toVec(lon, lat) {
  const c = Math.cos(lat * RAD);
  return [c * Math.cos(lon * RAD), c * Math.sin(lon * RAD), Math.sin(lat * RAD)];
}

/**
 * Great-circle arc between two unit vectors, lifted off the surface mid-flight.
 * @param {Vec3} a
 * @param {Vec3} b
 * @param {number} steps
 * @returns {Vec3[]}
 */
export function arc(a, b, steps = 48) {
  const dot = Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2]));
  const angle = Math.acos(dot);
  const sin = Math.sin(angle);
  if (sin < 1e-6) return [a, b];
  /** @type {Vec3[]} */
  const points = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    const lift = 1 + angle * 0.2 * Math.sin(Math.PI * t);
    const wa = (Math.sin((1 - t) * angle) / sin) * lift;
    const wb = (Math.sin(t * angle) / sin) * lift;
    points.push([a[0] * wa + b[0] * wb, a[1] * wa + b[1] * wb, a[2] * wa + b[2] * wb]);
  }
  return points;
}

/**
 * Evenly spaced dots on land, laid out in staggered rows of latitude.
 * @param {(lon: number, lat: number) => boolean} isLand
 * @param {number} step row spacing in degrees
 * @returns {Vec3[]}
 */
export function landLattice(isLand, step) {
  /** @type {Vec3[]} */
  const dots = [];
  let row = 0;
  for (let lat = -58; lat <= 82; lat += step, row++) {
    const count = Math.round((360 * Math.cos(lat * RAD)) / step);
    for (let i = 0; i < count; i++) {
      const lon = -180 + ((i + (row % 2) / 2) * 360) / count;
      if (isLand(lon, lat)) dots.push(toVec(lon, lat));
    }
  }
  return dots;
}

/**
 * Signed shortest turn from one longitude to another, in degrees.
 * @param {number} from
 * @param {number} to
 */
export function shortestTurn(from, to) {
  return ((((to - from) % 360) + 540) % 360) - 180;
}
