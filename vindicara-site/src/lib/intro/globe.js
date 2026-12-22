// WebGL globe for the homepage: a white planet with platinum land, and
// silver lines carrying signed actions toward one human.
// Drag to spin it. Loaded on demand, so three.js never delays the page.
import * as THREE from 'three';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';
import { geoEquirectangular, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import world from 'world-atlas/countries-110m.json';
import { landLattice, shortestTurn } from './geometry.js';
import { SCENES } from './scenes.js';

/** @typedef {import('./geometry.js').Vec3} Vec3 */

const RAD = Math.PI / 180;
const SEGMENTS = 72;
const SIDES = 8;
const GROW_MS = 1400;
const FLIGHT_MS = 12000;
const TAIL = 0.75; // length of the running light, as a share of its line

/** Geographic axes to three.js axes: longitude 0 faces the camera, north is up. */
const world3 = (/** @type {Vec3} */ v) => new THREE.Vector3(v[1], v[2], v[0]);

/** Land test from a one-time raster: milliseconds, where point-in-polygon took seconds. */
function landTest() {
  const w = 1440, h = 720;
  const mask = document.createElement('canvas');
  mask.width = w; mask.height = h;
  const ctx = mask.getContext('2d', { willReadFrequently: true });
  if (!ctx) return () => false;
  const flat = /** @type {any} */ (geoEquirectangular()).fitSize([w, h], { type: 'Sphere' });
  ctx.beginPath();
  geoPath(flat, ctx)(feature(/** @type {any} */ (world), /** @type {any} */ (world).objects.countries));
  ctx.fill();
  const px = ctx.getImageData(0, 0, w, h).data;
  return (/** @type {number} */ lon, /** @type {number} */ lat) => {
    const x = Math.min(w - 1, Math.floor(((lon + 180) / 360) * w));
    const y = Math.min(h - 1, Math.floor(((90 - lat) / 180) * h));
    return px[(y * w + x) * 4 + 3] > 128;
  };
}

/** Land as raised hexagonal columns, one instanced draw call. */
function makeLand() {
  const dots = landLattice(landTest(), 1.15);
  const column = new THREE.CylinderGeometry(0.0074, 0.0084, 0.022, 6).rotateX(Math.PI / 2);
  const material = new THREE.MeshStandardMaterial({ color: 0xe6e9ee, roughness: 0.38, metalness: 0.4, envMapIntensity: 1.5 });
  const land = new THREE.InstancedMesh(column, material, dots.length);
  const slot = new THREE.Object3D();
  dots.forEach((d, i) => {
    slot.position.copy(world3(d)).multiplyScalar(1.01);
    slot.lookAt(0, 0, 0);
    slot.updateMatrix();
    land.setMatrixAt(i, slot.matrix);
  });
  return land;
}

/**
 * A silver line with a white light running inside it. The light is painted on
 * the line's own surface, so it is never wider than the line and cannot bleed.
 * @param {any} silver
 */
function makeLine(silver) {
  const light = { value: -1 }; // position along the line, 0 to 1; below 0 is off
  const material = silver.clone();
  material.defines = { ...material.defines, USE_UV: '' };
  material.onBeforeCompile = (/** @type {any} */ shader) => {
    shader.uniforms.light = light;
    shader.fragmentShader = 'uniform float light;\n' + shader.fragmentShader.replace(
      '#include <dithering_fragment>',
      `#include <dithering_fragment>
      float lit = smoothstep(light - ${TAIL}, light - ${TAIL * 0.4}, vUv.x) * (1.0 - step(light, vUv.x));
      lit *= smoothstep(0.45, 0.75, dot(normalize(vNormal), normalize(vViewPosition))); // silver edges hold its shape on white
      gl_FragColor.rgb = mix(gl_FragColor.rgb, vec3(1.0), lit);`
    );
  };
  return { material, light };
}

/**
 * Arcs, agent markers, and the human they lead to, for one scene.
 * @param {typeof SCENES[number]} scene
 */
function makeActions(scene) {
  const group = new THREE.Group();
  const silver = new THREE.MeshStandardMaterial({ color: 0xaab2be, roughness: 0.24, metalness: 0.7, envMapIntensity: 1.6 });
  const steel = new THREE.MeshStandardMaterial({ color: 0x8c95a3, roughness: 0.22, metalness: 0.7, envMapIntensity: 1.5 });
  const flights = scene.arcs.map((points) => {
    const curve = new THREE.CatmullRomCurve3(points.map((p) => world3(p).multiplyScalar(1.03)));
    const { material, light } = makeLine(silver);
    const line = new THREE.Mesh(new THREE.TubeGeometry(curve, SEGMENTS, 0.0036, SIDES), material);
    const agent = new THREE.Mesh(new THREE.SphereGeometry(0.013, 24, 24), silver);
    agent.position.copy(curve.getPoint(0));
    group.add(line, agent);
    return { tube: line.geometry, light };
  });
  const hub = world3(scene.hub).multiplyScalar(1.035);
  const core = new THREE.Mesh(new THREE.SphereGeometry(0.024, 32, 32), steel);
  core.position.copy(hub);
  const ring = new THREE.Mesh(
    new THREE.RingGeometry(0.038, 0.042, 64),
    new THREE.MeshBasicMaterial({ color: 0x6b7482, transparent: true, side: THREE.DoubleSide, depthWrite: false })
  );
  ring.position.copy(hub);
  ring.lookAt(hub.clone().multiplyScalar(2));
  group.add(core, ring);
  return { group, flights, ring };
}

/**
 * Start the globe on a canvas. Throws if the browser has no WebGL.
 * @param {HTMLCanvasElement} canvas
 * @returns {{ show: (scene: number) => void, destroy: () => void }}
 */
export function createGlobe(canvas) {
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
  renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 2));
  const stage = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(18, 1, 0.1, 50);

  // A soft studio room gives the silver something to reflect; the key light
  // shades the white sphere so it reads as round against a white page.
  const studio = new THREE.PMREMGenerator(renderer);
  const room = studio.fromScene(new RoomEnvironment(), 0.04);
  stage.environment = room.texture;
  studio.dispose();
  const key = new THREE.DirectionalLight(0xffffff, 1.6); key.position.set(-1.2, 3, 2.6);
  stage.add(key, new THREE.HemisphereLight(0xffffff, 0xd5dae2, 1.1));

  const planet = new THREE.Group();
  const ocean = new THREE.Mesh(
    new THREE.SphereGeometry(1, 96, 96),
    new THREE.MeshStandardMaterial({ color: 0xdde2ea, roughness: 0.75, metalness: 0 })
  );
  const scenes = SCENES.map(makeActions);
  planet.add(ocean, makeLand(), ...scenes.map((s) => s.group));
  stage.add(planet);

  const beside = matchMedia('(min-width: 801px)'); // same breakpoint as the page layout
  let current = 0, since = performance.now(), previous = since, frame = 0;
  const home = () => SCENES[current].lon;
  let radius = 1; // on-screen size of the globe, in pixels
  let lon = home() - (still ? 0 : 70), spin = 0, free = false;
  /** @type {number | null} */
  let grabbed = null;

  /** @param {number} now */
  function draw(now) {
    const age = now - since;
    scenes.forEach((s, i) => { s.group.visible = i === current; });
    const { flights, ring } = scenes[current];
    const drawn = still ? 1 : 1 - (1 - Math.min(1, age / GROW_MS)) ** 3;
    flights.forEach((f, i) => {
      f.tube.setDrawRange(0, Math.ceil(drawn * SEGMENTS) * SIDES * 6);
      const t = ((age - GROW_MS) / FLIGHT_MS + i / flights.length) % 1;
      // Travel until the tail has reached the human, then rest before the next.
      f.light.value = !still && drawn === 1 && t < 0.7 ? (t / 0.7) * (1 + TAIL) : -1;
    });
    const beat = still ? 0.3 : (age / 2100) % 1;
    ring.scale.setScalar(1 + beat * 1.5);
    ring.material.opacity = 1 - beat;
    planet.rotation.y = -lon * RAD;
    renderer.render(stage, camera);
  }

  /** @param {number} now */
  function tick(now) {
    // Time-based motion, so a 120 Hz display does not run at double speed.
    const dt = Math.min(100, now - previous);
    previous = now;
    const k = 1 - Math.exp(-dt / 420);
    if (grabbed === null && free) {
      spin += (-0.006 - spin) * (1 - Math.exp(-dt / 900)); // coast, then a slow turn
      lon += spin * dt;
    } else if (grabbed === null) {
      lon += shortestTurn(lon, home() + 8 * Math.sin(now / 5200)) * k;
    }
    draw(now);
    frame = requestAnimationFrame(tick);
  }

  function resize() {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (!w || !h) return;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    // The whole globe is in view. Beside the menu it reaches in under the text,
    // where the page fades it out; on phones it sits above the menu.
    const side = beside.matches;
    radius = side ? Math.min(h * 0.46, w * 0.33) : Math.min(w, h) * 0.43;
    const x = side ? w * 0.97 - radius : w / 2;
    const y = h / 2;
    planet.rotation.x = 22 * RAD;
    if (still && !free) lon = home();
    camera.position.z = 1 / Math.sin(Math.atan(((radius * 2) / h) * Math.tan((camera.fov / 2) * RAD)));
    camera.setViewOffset(w, h, w / 2 - x, h / 2 - y, w, h);
    camera.updateProjectionMatrix();
    draw(performance.now());
  }

  /** @param {PointerEvent} e */
  function grab(e) { grabbed = e.clientX; spin = 0; free = true; canvas.setPointerCapture(e.pointerId); }
  /** @param {PointerEvent} e */
  function drag(e) {
    if (grabbed === null) return;
    const turn = ((grabbed - e.clientX) / radius) / RAD;
    grabbed = e.clientX;
    lon += turn;
    spin = Math.max(-0.2, Math.min(0.2, turn / 16));
    if (still) draw(performance.now());
  }
  const release = () => { grabbed = null; };
  canvas.addEventListener('pointerdown', grab);
  canvas.addEventListener('pointermove', drag);
  canvas.addEventListener('pointerup', release);
  canvas.addEventListener('pointercancel', release);

  const sized = new ResizeObserver(resize);
  sized.observe(canvas);
  resize();
  if (!still) frame = requestAnimationFrame(tick);

  return {
    show(next) {
      free = false;
      if (next === current) return;
      current = next;
      since = performance.now();
      if (!still) return;
      lon = home();
      draw(since);
    },
    destroy() {
      cancelAnimationFrame(frame);
      sized.disconnect();
      canvas.removeEventListener('pointerdown', grab);
      canvas.removeEventListener('pointermove', drag);
      canvas.removeEventListener('pointerup', release);
      canvas.removeEventListener('pointercancel', release);
      stage.traverse((/** @type {any} */ o) => { o.geometry?.dispose(); o.material?.dispose(); });
      room.dispose();
      renderer.dispose();
    }
  };
}
