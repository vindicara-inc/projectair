<script>
  import SiteHeader from '$lib/components/SiteHeader.svelte';
  import Monitor from '$components/Monitor.svelte';
</script>
<svelte:head>
  <title>Project AIR · Monitor</title>
  <meta name="description" content="Read every AI agent action against 16 detectors: 10 OWASP Agentic, 3 OWASP LLM, and 3 AIR-native. 14 of them run offline with no configuration." />
</svelte:head>
<SiteHeader />
<Monitor />
