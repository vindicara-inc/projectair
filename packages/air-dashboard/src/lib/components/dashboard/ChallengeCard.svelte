<script lang="ts">
  // One halted action waiting on a human. The dashboard shows what is halted
  // and why, then says where to decide it. There is no approve button here on
  // purpose: an approval is a fresh IdP sign-in the agent verifies and signs
  // into its own chain, which a click in this browser cannot be.
  import { approveCommand, type QueuedChallenge } from '../../agdr/challenges.ts';

  let { item }: { item: QueuedChallenge } = $props();

  let copied = $state(false);
  const command = $derived(approveCommand(item.challengeId));
  const args = $derived(Object.keys(item.toolArgs).length ? JSON.stringify(item.toolArgs, null, 2) : '(no arguments)');

  function formatTime(iso: string): string {
    try { return new Date(iso).toLocaleTimeString(); }
    catch { return '--:--'; }
  }

  async function copyCommand(): Promise<void> {
    try {
      await navigator.clipboard.writeText(command);
      copied = true;
      setTimeout(() => (copied = false), 1600);
    } catch {
      copied = false;
    }
  }
</script>

<div class="glass-panel rounded-xl p-4 border border-red-400/40 flex flex-col gap-3">
  <div class="flex justify-between items-start gap-3">
    <div class="min-w-0">
      <div class="font-mono text-[10px] tracking-wider text-white font-semibold">WAITING FOR A HUMAN</div>
      <div class="text-sm font-semibold text-white mt-1 leading-snug">
        <span class="font-mono">{item.toolName ?? 'unnamed tool'}</span> is halted
      </div>
    </div>
    <div class="text-right flex-shrink-0">
      <div class="font-mono text-[10px] text-white">step {item.recordIndex}</div>
      <div class="font-mono text-[10px] text-white">{formatTime(item.record.timestamp)}</div>
    </div>
  </div>

  <div class="text-xs text-white leading-relaxed">
    <span class="font-semibold">Why it halted:</span>
    {item.blockedReason ?? 'The containment policy requires a human for this action.'}
  </div>

  <pre class="text-xs p-2 overflow-auto text-white bg-black/40 border border-white/10 max-h-32 whitespace-pre-wrap break-all" style="font-family: var(--font-data);">{args}</pre>

  {#if item.findings.length > 0}
    <div class="flex flex-col gap-1">
      <div class="font-mono text-[10px] tracking-wider text-white font-semibold">FINDINGS SO FAR</div>
      {#each item.findings as f (`${f.detector_id}:${f.step_id}`)}
        <div class="text-xs text-white">
          <span class="font-semibold" style="color: {f.severity === 'medium' ? 'var(--color-warning)' : 'var(--color-critical)'};">{f.detector_id}</span>
          {f.title} <span class="font-mono text-[10px]">(step {f.step_index})</span>
        </div>
      {/each}
    </div>
  {/if}

  <div class="flex flex-col gap-2 pt-2 border-t border-white/10">
    <div class="text-xs text-white leading-relaxed">
      Deciding takes a fresh sign-in that the agent checks and signs onto its own chain, so it happens in Flightdeck or the CLI, not here.
    </div>
    {#if item.consoleUrl}
      <a href={item.consoleUrl} target="_blank" rel="noopener noreferrer"
        class="block text-center py-2 text-xs font-semibold rounded-lg bg-cyan-500/20 border border-cyan-300/50 text-white hover:bg-cyan-500/30 transition-all">
        Open this run in Flightdeck
      </a>
    {/if}
    <div class="flex items-start gap-2">
      <code class="flex-1 text-[11px] p-2 bg-black/50 border border-white/10 text-white break-all" style="font-family: var(--font-data);">{command}</code>
      <button onclick={copyCommand}
        class="flex-shrink-0 px-2 py-2 text-[10px] font-semibold rounded-md border border-white/30 text-white hover:bg-white/10 transition-all">
        {copied ? 'Copied' : 'Copy'}
      </button>
    </div>
    <div class="text-[11px] text-white">Add <span class="font-mono">--deny</span> to refuse it. The command shows the halted step and asks before signing.</div>
  </div>
</div>
