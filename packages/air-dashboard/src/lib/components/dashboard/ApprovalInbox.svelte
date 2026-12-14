<script lang="ts">
  // Every halted action on the loaded chain that no signed HUMAN_APPROVAL has
  // resolved yet, with where to decide it. Read-only by design.
  import type { QueuedChallenge } from '../../agdr/challenges.ts';
  import ChallengeCard from './ChallengeCard.svelte';

  let { items = [], onClose }: { items: QueuedChallenge[]; onClose: () => void } = $props();
</script>

<div class="fixed inset-0 z-[100] bg-black/80 backdrop-blur-xl flex items-center justify-center">
  <div class="glass-panel w-[920px] max-w-[calc(100vw-32px)] max-h-[85vh] rounded-3xl overflow-hidden border border-red-400/40 shadow-2xl">
    <div class="bg-gradient-to-r from-red-700 via-violet-700 to-indigo-700 px-8 py-6 flex items-center justify-between">
      <div>
        <h2 class="text-2xl font-semibold text-white">Waiting for a human</h2>
        <p class="text-white text-sm mt-1">Halted actions on this chain that nobody has decided yet</p>
      </div>
      <button onclick={onClose} aria-label="Close" class="text-4xl leading-none text-white hover:opacity-80 transition-opacity">&times;</button>
    </div>

    <div class="p-6 overflow-auto max-h-[calc(85vh-180px)] space-y-4 custom-scroll">
      {#each items as item (item.challengeId)}
        <ChallengeCard {item} />
      {:else}
        <div class="text-center py-12 text-white">Nothing is waiting on a human</div>
      {/each}
    </div>

    <div class="p-6 border-t border-white/10 flex justify-end">
      <button onclick={onClose} class="px-8 py-3 text-sm font-semibold text-white hover:opacity-80 transition-opacity">Close</button>
    </div>
  </div>
</div>
