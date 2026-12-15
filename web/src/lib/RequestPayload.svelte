<script lang="ts">
  import type { RequestRecord } from "./types";
  import { isSecretItems } from "./payload";
  import GPGSignView from "./GPGSignView.svelte";
  import HTTPRequestView from "./HTTPRequestView.svelte";
  import SSHSignView from "./SSHSignView.svelte";
  import SearchView from "./SearchView.svelte";
  import SecretItemsView from "./SecretItemsView.svelte";

  let { request }: { request: RequestRecord } = $props();
</script>

<div class="payload">
  {#if request.type === "search"}
    <SearchView data={request.data} />
  {:else if request.type === "gpg_sign"}
    <GPGSignView info={request.data} />
  {:else if request.type === "http_request"}
    <HTTPRequestView data={request.data} />
  {:else if request.type === "ssh_sign"}
    <SSHSignView data={request.data} />
  {:else if isSecretItems(request)}
    <SecretItemsView {request} />
  {:else if request.type === "other"}
    <!-- A type that this build does not know shows its data as text (ADR 0016). -->
    <pre class="text-block">{JSON.stringify(request.data, null, 2)}</pre>
  {/if}
</div>

<style>
  .payload :global(h4) {
    font-size: 13px;
    font-weight: 600;
    color: var(--color-text-muted);
    margin: 0 0 8px 0;
  }
</style>
