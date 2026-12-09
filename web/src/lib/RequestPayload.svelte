<script lang="ts">
  import type { RequestRecord } from "./types";
  import { secretObjects } from "./payload";

  let { request }: { request: RequestRecord } = $props();

  let copiedPath = $state<string | null>(null);

  function commitBody(msg: string): string {
    const lines = msg.split("\n");
    if (lines.length <= 1) return "";
    const body = lines.slice(1).join("\n").replace(/^\n/, "");
    return body.trimEnd();
  }

  async function copyToClipboard(path: string) {
    await navigator.clipboard.writeText(path);
    copiedPath = path;
    setTimeout(() => {
      copiedPath = null;
    }, 2000);
  }
</script>

{#snippet attributesTable(attributes: Record<string, string>)}
  <table class="attributes-table">
    <tbody>
      {#each Object.entries(attributes) as [key, value]}
        <tr>
          <td class="attr-key">{key}</td>
          <td class="attr-value">{value}</td>
        </tr>
      {/each}
    </tbody>
  </table>
{/snippet}

{#if request.type === "search"}
  <div class="search-criteria">
    <h4>Search Criteria</h4>
    {#if Object.keys(request.data.attributes ?? {}).length > 0}
      {@render attributesTable(request.data.attributes ?? {})}
    {:else}
      <p class="no-criteria">No search criteria specified</p>
    {/if}
  </div>
{:else if request.type === "gpg_sign"}
  {@const info = request.data}
  {@const signerLabel =
    info.kind === "tag" ? "Tagger" : info.kind === "push" ? "Pusher" : "Author"}
  <div class="gpg-sign-content">
    <div class="commit-meta">
      {#if info.kind === "tag" && info.tag_name}
        <div class="meta-row">
          <span class="meta-label">Tag</span>
          <span class="meta-value">{info.tag_name}</span>
        </div>
      {/if}
      <div class="meta-row">
        <span class="meta-label">{signerLabel}</span>
        <span class="meta-value">{info.author}</span>
      </div>
      {#if info.kind === "push" && info.pushee}
        <div class="meta-row">
          <span class="meta-label">Pushee</span>
          <span class="meta-value mono">{info.pushee}</span>
        </div>
      {/if}
      <div class="meta-row">
        <span class="meta-label">Key</span>
        <span class="meta-value mono">{info.key_id}</span>
      </div>
      {#if info.kind === "tag" && info.target}
        <div class="meta-row">
          <span class="meta-label">Target</span>
          <span class="meta-value mono">{info.target}</span>
        </div>
      {/if}
    </div>

    {#if commitBody(info.commit_msg)}
      <details class="commit-body-toggle">
        <summary>Show full message</summary>
        <pre class="text-block commit-body">{commitBody(info.commit_msg)}</pre>
      </details>
    {/if}

    {#if info.changed_files?.length}
      <div class="changed-files">
        <span class="section-label"
          >Changed files ({info.changed_files.length})</span
        >
        {#each info.changed_files.slice(0, 5) as file}
          <div class="file-path mono">{file}</div>
        {/each}
        {#if info.changed_files.length > 5}
          <details>
            <summary>{info.changed_files.length - 5} more files</summary>
            {#each info.changed_files.slice(5) as file}
              <div class="file-path mono">{file}</div>
            {/each}
          </details>
        {/if}
      </div>
    {/if}

    <details class="secondary-meta">
      <summary>More details</summary>
      {#if info.committer && info.committer !== info.author}
        <div>Committer: {info.committer}</div>
      {/if}
      {#if info.parent_hash}
        <div class="mono">Parent: {info.parent_hash}</div>
      {/if}
    </details>
  </div>
{:else if request.type === "http_request"}
  <div class="items">
    <h4>Operation</h4>
    {@render attributesTable({
      operation: request.data.operation,
      ...Object.fromEntries(
        (request.data.params ?? []).map((p) => [p.name, p.values.join(", ")]),
      ),
      request: `${request.data.method} ${request.data.url}`,
    })}
    {#each request.data.shown ?? [] as field (field.path)}
      <h4>{field.path}</h4>
      <pre class="text-block">{JSON.stringify(field.value, null, 2)}</pre>
    {/each}
  </div>
{:else if request.type === "ssh_sign"}
  <div class="items">
    <h4>Key to Sign With</h4>
    {@render attributesTable({
      key: request.data.comment || request.data.fingerprint,
      fingerprint: request.data.fingerprint,
      ...(request.data.destination ? { host: request.data.destination } : {}),
    })}
  </div>
{:else}
  <div class="items">
    <h4>
      {request.type === "delete"
        ? "Items to Delete"
        : request.type === "write"
          ? "Items to Write"
          : "Requested Secrets"}
    </h4>
    {#each secretObjects(request) as item}
      <div class="item-card">
        <div class="item-header">
          <span class="item-label">{item.label || "Unnamed"}</span>
          <button
            class="copy-btn"
            onclick={() => copyToClipboard(item.path)}
            title="Copy item path"
          >
            {#if copiedPath === item.path}
              <svg
                xmlns="http://www.w3.org/2000/svg"
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <polyline points="20 6 9 17 4 12"></polyline>
              </svg>
            {:else}
              <svg
                xmlns="http://www.w3.org/2000/svg"
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
                <path
                  d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"
                ></path>
              </svg>
            {/if}
          </button>
        </div>
        {#if item.attributes && Object.keys(item.attributes).length > 0}
          {@render attributesTable(item.attributes)}
        {/if}
      </div>
    {/each}
  </div>
{/if}

<style>
  .search-criteria {
    margin-bottom: 16px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--color-border);
  }

  .search-criteria h4 {
    font-size: 13px;
    font-weight: 600;
    color: var(--color-text-muted);
    margin: 0 0 8px 0;
  }

  .no-criteria {
    font-size: 13px;
    color: var(--color-text-muted);
    font-style: italic;
    margin: 0;
  }

  .items {
    margin-bottom: 16px;
  }

  .items h4 {
    font-size: 13px;
    font-weight: 600;
    color: var(--color-text-muted);
    margin: 0 0 8px 0;
  }

  .item-card {
    background-color: var(--color-bg);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-sm);
    padding: 10px 12px;
    margin-bottom: 8px;
  }

  .item-card:last-child {
    margin-bottom: 0;
  }

  .item-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 6px;
  }

  .item-label {
    font-weight: 500;
    font-size: 14px;
    color: var(--color-text);
  }

  .copy-btn {
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 4px;
    background: transparent;
    border: 1px solid var(--color-border);
    border-radius: var(--radius-sm);
    color: var(--color-text-muted);
    cursor: pointer;
    transition: all 0.15s ease;
  }

  .copy-btn:hover {
    background-color: var(--color-surface);
    color: var(--color-text);
    border-color: var(--color-text-muted);
  }

  .attributes-table {
    width: 100%;
    font-size: 12px;
    border-collapse: collapse;
  }

  .attributes-table tr {
    border-top: 1px solid var(--color-border);
  }

  .attributes-table td {
    padding: 4px 0;
  }

  .attr-key {
    color: var(--color-text-muted);
    width: 40%;
    padding-right: 8px;
  }

  .attr-value {
    color: var(--color-text);
    word-break: break-all;
  }

  /* GPG sign card styles */
  .gpg-sign-content {
    margin-bottom: 16px;
  }

  .commit-meta {
    margin-bottom: 12px;
  }

  .meta-row {
    display: flex;
    gap: 8px;
    font-size: 13px;
    padding: 2px 0;
  }

  .meta-label {
    color: var(--color-text-muted);
    min-width: 50px;
  }

  .meta-value {
    color: var(--color-text);
  }

  .mono {
    font-family: ui-monospace, "SF Mono", Monaco, monospace;
    font-size: 12px;
  }

  .commit-body-toggle {
    margin-bottom: 12px;
  }

  .commit-body-toggle summary {
    font-size: 12px;
    color: var(--color-primary);
    cursor: pointer;
  }

  .changed-files {
    margin-bottom: 12px;
  }

  .section-label {
    display: block;
    font-size: 13px;
    font-weight: 600;
    color: var(--color-text-muted);
    margin-bottom: 4px;
  }

  .file-path {
    font-size: 12px;
    color: var(--color-text);
    padding: 2px 0;
  }

  .changed-files details summary {
    font-size: 12px;
    color: var(--color-primary);
    cursor: pointer;
    padding-top: 4px;
  }

  .secondary-meta {
    font-size: 12px;
    color: var(--color-text-muted);
  }

  .secondary-meta summary {
    color: var(--color-primary);
    cursor: pointer;
  }

  .secondary-meta div {
    padding: 2px 0;
  }
</style>
