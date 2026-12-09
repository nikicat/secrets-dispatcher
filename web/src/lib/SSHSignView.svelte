<script lang="ts">
  import type { SSHSignPayload } from "./types";
  import PropsTable from "./PropsTable.svelte";

  let { data }: { data: SSHSignPayload } = $props();
</script>

<div class="items">
  <h4>Key to Sign With</h4>
  <PropsTable
    rows={{
      key: data.comment || data.fingerprint,
      fingerprint: data.fingerprint,
      host: data.destination,
    }}
  />
</div>
