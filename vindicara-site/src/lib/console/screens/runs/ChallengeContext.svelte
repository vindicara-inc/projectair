<script lang="ts">
  // The run up to a halted action: the last steps before it and the findings
  // raised so far, so nobody approves a tool call blind.
  import type { CloudFinding, TimelineEntry } from '$lib/console/api/cloud-types';

  let { steps, findings }: { steps: TimelineEntry[]; findings: CloudFinding[] } = $props();

  function sevClass(severity: string): string {
    const s = severity.toLowerCase();
    if (s === 'critical' || s === 'high') return 's-expired';
    if (s === 'medium') return 's-uncovered';
    return 's-covered';
  }
</script>

<div class="ctx">
  <div class="col">
    <div class="lab">Steps before it</div>
    {#if steps.length}
      <ol>
        {#each steps as s (s.step_id)}
          <li><span class="mono">#{s.ordinal} {s.kind}</span><span class="sum" title={s.summary}>{s.summary}</span></li>
        {/each}
      </ol>
    {:else}
      <p>This is the first step of the run.</p>
    {/if}
  </div>
  <div class="col">
    <div class="lab">Findings so far</div>
    {#if findings.length}
      <ul>
        {#each findings as f (`${f.detector_id}:${f.step_id}`)}
          <li>
            <span class="st {sevClass(f.severity)}">{f.severity}</span>
            <span class="ft"><b>{f.detector_id}</b> {f.title} <span class="mono">at step {f.step_index}</span></span>
          </li>
        {/each}
      </ul>
    {:else}
      <p>No detector has flagged anything up to this step.</p>
    {/if}
  </div>
</div>

<style>
  .ctx { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  .col { display: flex; flex-direction: column; gap: 6px; min-width: 0; }
  .lab { font-family: var(--mono); font-size: 10px; letter-spacing: .16em; text-transform: uppercase; color: var(--ink); font-weight: 600; }
  ol, ul { margin: 0; padding: 0; list-style: none; display: flex; flex-direction: column; gap: 6px; }
  li { display: flex; gap: 10px; align-items: baseline; font-size: 12px; color: var(--ink); min-width: 0; }
  .sum { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .ft { line-height: 1.45; }
  .mono { font-family: var(--mono); font-size: 11px; white-space: nowrap; color: var(--ink); }
  p { margin: 0; font-size: 12px; color: var(--ink); }
  @media (max-width: 980px) { .ctx { grid-template-columns: 1fr; } }
</style>
