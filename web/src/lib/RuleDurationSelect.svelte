<script module lang="ts">
  import { settings } from "./settings";
  import { ruleDurations } from "./types";

  // The duration of the next rule the user makes, shared by every select.
  export const ruleDuration = $state({ value: settings.ruleDuration.get() });
</script>

<script lang="ts">
  let { disabled = false }: { disabled?: boolean } = $props();
</script>

<select
  class="rule-duration"
  aria-label="Rule duration"
  bind:value={ruleDuration.value}
  onchange={() => settings.ruleDuration.set(ruleDuration.value)}
  {disabled}
>
  {#each ruleDurations as d (d)}
    <option value={d}>{d}</option>
  {/each}
</select>

<style>
  .rule-duration {
    color-scheme: dark;
    font-size: 12px;
    padding: 2px 4px;
    color: var(--color-text);
    background-color: var(--color-surface);
    border: 1px solid var(--color-border);
    border-radius: 4px;
  }
</style>
