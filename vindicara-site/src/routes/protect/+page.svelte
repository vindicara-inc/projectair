<script>
  import SiteHeader from '$lib/components/SiteHeader.svelte';
  import Protect from '$components/Protect.svelte';
</script>
<svelte:head>
  <title>Project AIR · Protect</title>
  <meta name="description" content="Halt an AI agent when it breaches policy. Project AIR runs deterministic checks for secrets, network egress, scope, and exfiltration." />
</svelte:head>
<SiteHeader />
<Protect />
