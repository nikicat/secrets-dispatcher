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
{/if}
