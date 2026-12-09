<script lang="ts">
  import type { HTTPRequestPayload } from "./types";
  import { httpRequestRows } from "./payload";
  import PropsTable from "./PropsTable.svelte";

  let { data }: { data: HTTPRequestPayload } = $props();
</script>

<div class="items">
  <h4>Operation</h4>
  <PropsTable rows={httpRequestRows(data)} />
  {#each data.shown ?? [] as field}
    <h4>{field.path}</h4>
    <pre class="text-block">{JSON.stringify(field.value, null, 2)}</pre>
  {/each}
</div>
