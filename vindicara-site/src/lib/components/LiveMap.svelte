<script>
  // @ts-nocheck
  // Live world-map hero: dotted map + glowing download, visitor and active dots,
  // LIVE indicator, headline, legend and the live download count. Sits at the top
  // of the Get Started page. Every number comes from /api/live-map via DotMap.
  import DotMap from '$lib/components/DotMap.svelte';

  /** @type {number | null} */
  let installs = null;

  /** @param {any} d */
  function onData(d) {
    if (typeof d.installsMonth === 'number') installs = d.installsMonth;
  }
</script>

<div class="livemap">
  <div class="lm-live"><span class="lm-live-dot" aria-hidden="true"></span>Live</div>
  <h1>Where Project <span class="air">AIR</span> is downloaded and read.</h1>
  <div class="lm-map"><DotMap {onData} /></div>
  <p class="lm-cap"><b>Gold</b> shows PyPI downloads by country over the last 30 days. <b>White</b> marks recent site visitors. <b>Red</b> lights up where someone visited in the last 30 minutes.</p>
  <div class="lm-legend">
    <span><i class="lm-dot lm-install"></i>Downloads</span>
    <span><i class="lm-dot lm-active"></i>Visitors</span>
    <span><i class="lm-dot lm-new"></i>Active now</span>
  </div>
  {#if installs !== null}
    <p class="lm-count">
      <b>{installs.toLocaleString()}</b> {installs === 1 ? 'download' : 'downloads'} from PyPI in the last 30 days by pip, uv and other package installers.
      Mirrors, browsers and unidentified clients are left out; CI jobs that use pip still count.
      Releases from 1.4.0 on come from packages.vindicara.io and are not counted yet.
    </p>
  {/if}
</div>

<style>
  .livemap { text-align: center; position: relative; margin-bottom: 56px; }
  .livemap h1 { font-size: 38px; margin: 12px auto 0; max-width: 24ch; line-height: 1.1; }
  .livemap h1 .air { color: var(--air2); }
  .lm-live { position: absolute; top: 0; right: 0; font-family: var(--mono, ui-monospace, Menlo, Consolas, monospace); font-size: 14px; letter-spacing: 0.22em; text-transform: uppercase; color: var(--air2); font-weight: 600; display: inline-flex; align-items: center; }
  .lm-live-dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: #ff5763; box-shadow: 0 0 9px rgba(255, 87, 99, 0.95); margin-right: 9px; animation: lmblink 1.5s ease-in-out infinite; }
  @keyframes lmblink { 0%, 100% { opacity: 1; } 50% { opacity: 0.3; } }
  .lm-cap { font-size: 16px; color: var(--white); line-height: 1.6; margin: 12px auto 8px; max-width: 72ch; font-family: var(--display, 'Spectral', serif); }
  .lm-map { position: relative; left: 50%; width: 100vw; transform: translateX(-50%); margin-top: 8px; }
  .lm-legend { display: flex; gap: 24px; justify-content: center; margin: 4px 0 12px; font-family: var(--mono, ui-monospace, Menlo, Consolas, monospace); font-size: 12px; letter-spacing: 0.03em; color: var(--white); }
  .lm-count { max-width: 64ch; margin: 0 auto; font-family: var(--mono, ui-monospace, Menlo, Consolas, monospace); font-size: 12px; line-height: 1.7; letter-spacing: 0.02em; color: var(--white); }
  .lm-count b { font-size: 14px; color: var(--white); }
  .lm-dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 8px; vertical-align: middle; }
  .lm-install { background: #ffc45c; box-shadow: 0 0 9px rgba(255, 196, 92, 0.9); }
  .lm-active { background: #fff; box-shadow: 0 0 9px rgba(255, 255, 255, 0.9); }
  .lm-new { background: #ff5763; box-shadow: 0 0 9px rgba(255, 87, 99, 0.9); }
  /* the map hero stands on the clean page background, no dotfield behind it */
  :global(body::after) { display: none !important; }
</style>
