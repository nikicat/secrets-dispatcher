<script lang="ts">
  import type { SearchPayload } from "./types";
  import PropsTable from "./PropsTable.svelte";

  let { data }: { data: SearchPayload } = $props();
</script>

<div class="search-criteria">
  <h4>Search Criteria</h4>
  {#if Object.keys(data.attributes ?? {}).length > 0}
    <PropsTable rows={data.attributes ?? {}} />
  {:else}
    <p class="no-criteria">No search criteria specified</p>
  {/if}
</div>

<style>
  .no-criteria {
    font-size: 13px;
    color: var(--color-text-muted);
    font-style: italic;
    margin: 0;
  }
</style>
