<script lang="ts">
  import type { RequestRecord } from "./types";
  import { secretObjects, secretsHeadings } from "./payload";
  import PropsTable from "./PropsTable.svelte";

  let {
    request,
  }: {
    request: Extract<RequestRecord, { type: keyof typeof secretsHeadings }>;
  } = $props();

  let copiedPath = $state<string | null>(null);

  async function copyToClipboard(path: string) {
    await navigator.clipboard.writeText(path);
    copiedPath = path;
    setTimeout(() => {
      copiedPath = null;
    }, 2000);
  }
</script>

<div class="items">
  <h4>{secretsHeadings[request.type]}</h4>
  {#each secretObjects(request) as item}
    <div class="item-card">
      <div class="item-header">
        <span class="item-label">{item.label || "Unnamed"}</span>
        <button
          class="copy-btn"
          onclick={() => copyToClipboard(item.path)}
          title="Copy item path"
        >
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
            {#if copiedPath === item.path}
              <polyline points="20 6 9 17 4 12"></polyline>
            {:else}
              <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
              <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"
              ></path>
            {/if}
          </svg>
        </button>
      </div>
      {#if item.attributes && Object.keys(item.attributes).length > 0}
        <PropsTable rows={item.attributes} />
      {/if}
    </div>
  {/each}
</div>

<style>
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
</style>
