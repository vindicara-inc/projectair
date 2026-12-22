// What the homepage globe shows for each row. Every scene is the product claim
// drawn once: agent actions in many places trace back to one accountable human.
// Decorative only. Places are illustrative and are not customer locations.
import { arc, toVec } from './geometry.js';

/** @typedef {import('./geometry.js').Vec3} Vec3 */
/** @typedef {{ lon: number, hub: Vec3, arcs: Vec3[][] }} Scene */

/**
 * @param {number[]} hub
 * @param {number[][]} agents
 */
const converge = (hub, agents) => ({
  hub: toVec(hub[0], hub[1]),
  arcs: agents.map((a) => arc(toVec(a[0], a[1]), toVec(hub[0], hub[1])))
});

const newYork = converge([-74, 40.7], [[-122.4, 37.8], [-99.1, 19.4], [-123.1, 49.3], [-46.6, -23.5], [-0.1, 51.5], [-149.9, 61.2]]);
const frankfurt = converge([8.7, 50.1], [[-9.1, 38.7], [31.2, 30], [55.3, 25.2], [24.9, 60.2], [3.4, 6.5], [-74, 40.7]]);
const tokyo = converge([139.7, 35.7], [[77.2, 28.6], [103.8, 1.3], [116.4, 39.9], [151.2, -33.9], [76.9, 43.2], [158.6, 53]]);

/**
 * @param {number} lon
 * @param {ReturnType<typeof converge>} group
 * @returns {Scene}
 */
const scene = (lon, group) => ({ lon, ...group });

/** In the order of the homepage rows: industry, use case, framework. */
export const SCENES = [
  scene(-88, newYork),
  scene(-5, frankfurt),
  scene(126, tokyo)
];
