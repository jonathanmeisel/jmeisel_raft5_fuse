<script>
  // What waits to be re-sealed after a revoke, and who is doing it. The
  // servers keep the list, so any device that can write a folder can
  // finish it: of each browser, one tab re-seals in the background, if
  // "Re-seal on this device" is on (account menu).
  import { onDestroy } from "svelte";
  import { resealCounter, resealLine } from "../lib/resealSummary.js";

  /// `onrunning` hears whether this tab is re-sealing now.
  let { fs, me, onrunning } = $props();
  const POLL_MS = 3000;

  let waiting = $state([]);
  let counts = $state({ done: 0, total: 0 });
  const count = resealCounter();
  /// "running", "elsewhere" (another tab of this browser) or "off".
  let here = $state("running");

  async function poll() {
    try {
      [waiting, here] = await Promise.all([fs.pruneStatus(), fs.pruning()]);
      counts = count(waiting.length);
      onrunning(waiting.some((w) => w.state === "pruning" && !w.by));
    } catch {}
  }
  poll();
  const timer = setInterval(poll, POLL_MS);
  onDestroy(() => clearInterval(timer));
  /// What this tab's re-seal is doing, or why it stopped.
  const detail = $derived(waiting.find((w) => w.detail)?.detail ?? "");
</script>

{#if waiting.length}
  <div class="prune">
    <div title={detail}>{resealLine(waiting, me, counts)}</div>
    <div class="note">
      {here === "off"
        ? "Re-sealing is off on this device. Anyone who can write the folder can finish it, on any device."
        : "Anyone who can write the folder can finish this, on any device."}
    </div>
  </div>
{/if}

<style>
  .prune {
    padding: 8px 14px; background: var(--warn-bg); border-bottom: 1px solid var(--border);
  }
</style>
