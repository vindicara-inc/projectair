<script>
  // Homepage: the company and where to go on the left, the globe on the right.
  // Pointing at (or tabbing to) a row turns the globe to that row's scene.
  import { onMount } from 'svelte';

  const WAYS_IN = [
    { label: 'By industry', sub: 'Healthcare, finance, government, AI platforms', href: '/solutions/healthcare' },
    { label: 'By use case', sub: 'Audit readiness, incident response, governance', href: '/solutions/audit-readiness' },
    { label: 'By framework', sub: 'SOC 2, HIPAA, ISO 42001, EU AI Act', href: '/solutions/soc2' }
  ];

  /** @type {HTMLCanvasElement} */
  let canvas;
  /** @type {ReturnType<typeof import('$lib/intro/globe.js').createGlobe> | undefined} */
  let globe;

  onMount(() => {
    let left = false;
    // Loaded after first paint. Without WebGL the panel stays plain white
    // and every link still works.
    import('$lib/intro/globe.js')
      .then(({ createGlobe }) => { if (!left) globe = createGlobe(canvas); })
      .catch((error) => console.warn('Homepage globe unavailable:', error));
    return () => { left = true; globe?.destroy(); };
  });
</script>

<svelte:head>
  <title>Vindicara — the accountability layer for AI agents</title>
  <meta name="description" content="Vindicara is the accountability layer for AI agents. Project AIR produces signed, tamper-evident, independently verifiable records of what an AI agent did and who authorized it, so every automated action traces back to a named human." />
  <link href="https://fonts.googleapis.com/css2?family=Spectral:wght@500;600;700&family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
</svelte:head>

<main>
  <div class="space"><canvas bind:this={canvas} aria-hidden="true"></canvas></div>

  <div class="panel">
    <header>
      <h1>VINDICARA</h1>
      <p class="tagline">The accountability layer for AI agents</p>
    </header>

    <nav aria-label="Ways in">
      {#each WAYS_IN as way, i}
        <a class="row" href={way.href} onpointerenter={() => globe?.show(i)} onfocus={() => globe?.show(i)}>
          <span class="label">{way.label}</span>
          <span class="sub">{way.sub}</span>
          <span class="arrow" aria-hidden="true">→</span>
        </a>
      {/each}
    </nav>

    <footer>
      <a class="enter" href="/home">Enter Project <span class="airx">AIR</span> →</a>
      <a class="plain" href="/about">About</a>
      <a class="plain" href="/pricing">Pricing</a>
      <a class="plain" href="/contact">Contact</a>
    </footer>
  </div>

  <section class="seo-narrative">
    <h2>Vindicara: the accountability layer for AI agents</h2>
    <p>Vindicara builds the accountability layer for AI agents. Our product, Project AIR, produces signed, tamper-evident, and independently verifiable records of what an AI agent did and who authorized it, so every automated action traces back to a named human.</p>
    <p>Project AIR spans detection (surfacing what went wrong), verification (proving the record is real), explanation (showing why an action happened), containment (halting an agent and binding the action to a human approval), and cross-agent trust (preserving the chain of custody when one agent delegates to another). It ships as an open-source SDK and command-line tool, alongside hosted and enterprise tiers.</p>
    <p>Teams adopt Vindicara three ways: by industry, such as healthcare; by use case, such as audit readiness; and by compliance framework, such as SOC 2. Vindicara runs Project AIR on its own production infrastructure and publishes a verifiable record of its own operations.</p>
    <p>Read more on our <a href="/about">About</a> page, explore the product on the <a href="/home">Project AIR</a> page, or see <a href="/pricing">pricing</a>.</p>
  </section>
</main>

<style>
  :global(body){margin:0;background:#fff}
  :global(body::after){display:none !important}  /* kill the global animated dotfield on this page */
  main{position:relative;display:grid;grid-template-columns:1fr 1fr;min-height:100vh;min-height:100dvh;font-family:'Inter',system-ui,sans-serif}
  .space{position:absolute;inset:0;overflow:hidden}
  canvas{position:absolute;inset:0;width:100%;height:100%;cursor:grab;touch-action:pan-y;
/* the globe dissolves into the page where the menu is */
    -webkit-mask-image:linear-gradient(to right,transparent 26%,rgba(0,0,0,.22) 44%,#000 60%);mask-image:linear-gradient(to right,transparent 26%,rgba(0,0,0,.22) 44%,#000 60%)}
  canvas:active{cursor:grabbing}

  .panel{position:relative;display:flex;flex-direction:column;justify-content:space-between;gap:48px;color:#070d1a;
    padding:clamp(28px,5vw,80px);min-width:0}
  h1{margin:0;font-family:'Spectral',serif;font-weight:600;font-size:clamp(34px,5vw,80px);letter-spacing:.08em;line-height:1;color:#070d1a}
  .tagline{margin:18px 0 0;font-size:clamp(16px,1.4vw,20px);line-height:1.4;color:#070d1a}

  nav{border-top:1px solid #b4bbc6}
  .row{display:grid;grid-template-columns:1fr auto;column-gap:20px;align-items:center;padding:22px 0;
    border-bottom:1px solid #b4bbc6;color:#070d1a;text-decoration:none}
  .label{font-family:'Spectral',serif;font-weight:600;font-size:clamp(24px,2.5vw,36px);line-height:1.15}
  .sub{grid-row:2;margin-top:6px;font-size:15px;line-height:1.45}
  .arrow{grid-column:2;grid-row:1 / span 2;font-size:24px;transition:transform .2s ease}
  .row:hover .label,.row:focus-visible .label{text-decoration:underline;text-decoration-thickness:2px;text-underline-offset:6px}
  .row:hover .arrow,.row:focus-visible .arrow{transform:translateX(6px)}

  footer{display:flex;flex-wrap:wrap;align-items:center;gap:14px 26px;font-size:15px}
  .enter{background:#070d1a;color:#fff;font-weight:600;text-decoration:none;padding:14px 22px;border-radius:6px}
  .enter:hover{background:#16213a}
  .airx{color:#ff5763;font-weight:700}
  .plain{color:#070d1a;text-decoration:none;padding:6px 0}
  .plain:hover{text-decoration:underline;text-underline-offset:4px}
  a:focus-visible{outline:2px solid #070d1a;outline-offset:4px}

  /* accessible, crawler-readable company/product description; visually hidden (screen readers + search engines read it) */
  .seo-narrative{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0 0 0 0);clip-path:inset(50%);white-space:normal;border:0}

  @media (max-width:800px){
    main{grid-template-columns:1fr;grid-template-rows:42vh auto}
    .space{position:relative;inset:auto}
    canvas{-webkit-mask-image:linear-gradient(to top,transparent,#000 14%);mask-image:linear-gradient(to top,transparent,#000 14%)}
    .panel{gap:32px}
    .row{padding:18px 0}
  }
  @media (prefers-reduced-motion: reduce){ .arrow{transition:none} }
</style>
