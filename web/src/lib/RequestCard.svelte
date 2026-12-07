<script lang="ts">
  import type { Choice, PendingRequest, RequestID } from "./types";
  import { autoApproveRule, secretObjects, typeLabel } from "./payload";
  import { approve, approveAndAutoApprove, deny, ApiError } from "./api";
  import ProcessChain from "./ProcessChain.svelte";
  import { displayPID, requesterText } from "./requester";

  interface Props {
    request: PendingRequest;
    onAction: () => void;
    autoApproveDurationSeconds: number;
  }

  let { request, onAction, autoApproveDurationSeconds }: Props = $props();
  const pid = $derived(displayPID(request.requester));

  // The choice whose call is running.
  let loading = $state<Choice["id"] | null>(null);

  function formatDurationShort(seconds: number): string {
    const m = Math.floor(seconds / 60);
    const s = seconds % 60;
    if (m > 0 && s === 0) return `${m}m`;
    if (m > 0) return `${m}m${s}s`;
    return `${s}s`;
  }
  let error = $state<string | null>(null);
  let timeLeft = $state("");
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

  function updateTimeLeft() {
    const now = Date.now();
    const expires = new Date(request.expires_at).getTime();
    const diff = expires - now;

    if (diff <= 0) {
      timeLeft = "Expired";
      return;
    }

    const minutes = Math.floor(diff / 60000);
    const seconds = Math.floor((diff % 60000) / 1000);
    timeLeft = `${minutes}m ${seconds.toString().padStart(2, "0")}s`;
  }

  $effect(() => {
    updateTimeLeft();
    const interval = setInterval(updateTimeLeft, 1000);
    return () => clearInterval(interval);
  });

  // Sends the choice through call, and shows the API's message, or fallback,
  // when it fails.
  async function choose(
    choice: Choice["id"],
    call: (id: RequestID) => Promise<unknown>,
    fallback: string,
  ) {
    loading = choice;
    error = null;
    try {
      await call(request.id);
      onAction();
    } catch (e) {
      error = e instanceof ApiError ? e.message : fallback;
    } finally {
      loading = null;
    }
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

<div class="card card--{request.type}">
  <div class="card-header">
    <div class="card-title">
      <div class="card-identity">
        <span class="type-badge type-badge--{request.type}">
          {typeLabel(request.type)}
        </span>
        <span class="request-id" title={request.id}
          >{request.id.slice(0, 8)}</span
        >
        <span class="session-id">
          {#if request.type === "gpg_sign"}
            PID {pid} · {request.data.repo_name}
          {:else if pid}
            PID {pid}
          {/if}
        </span>
      </div>
      <span class="item-summary">
        {request.summary}
      </span>
      <ProcessChain
        chain={request.requester.process_chain ?? []}
        fallbackText={requesterText(request.requester)}
      />
    </div>
    <span class="expires">Expires: {timeLeft}</span>
  </div>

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
      info.kind === "tag"
        ? "Tagger"
        : info.kind === "push"
          ? "Pusher"
          : "Author"}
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
          <pre class="text-block commit-body">{commitBody(
              info.commit_msg,
            )}</pre>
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
    {@const decoded = request.data.decoded}
    <div class="items">
      <h4>Operation</h4>
      {@render attributesTable({
        operation: request.data.operation,
        ...Object.fromEntries(
          (request.data.params ?? []).map((p) => [p.name, p.values.join(", ")]),
        ),
        request: `${request.data.method} ${request.data.url}`,
      })}
      {#if decoded?.type === "graphql"}
        {@render attributesTable({
          graphql: [decoded.data.type, decoded.data.name]
            .filter(Boolean)
            .join(" "),
        })}
        {#if decoded.data.variables !== undefined}
          <pre class="text-block http-body">{JSON.stringify(
              decoded.data.variables,
              null,
              2,
            )}</pre>
        {/if}
      {:else if decoded?.type === "git_push"}
        <h4>Refs to Update</h4>
        {@render attributesTable(
          Object.fromEntries(
            decoded.data.map((u) => [
              u.ref,
              `${u.old.slice(0, 12)} → ${u.new.slice(0, 12)}`,
            ]),
          ),
        )}
      {/if}
      {#each request.data.shown ?? [] as field (field.path)}
        <h4>{field.path}</h4>
        <pre class="text-block http-body">{JSON.stringify(
            field.value,
            null,
            2,
          )}</pre>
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

  {#if error}
    <div class="error">{error}</div>
  {/if}

  <div class="actions">
    <button
      class="btn-approve"
      onclick={() => choose("approve", approve, "Failed to approve")}
      disabled={loading !== null}
    >
      {#if loading === "approve"}
        Approving...
      {:else}
        Approve
      {/if}
    </button>
    {#if autoApproveRule(request)}
      <button
        class="btn-approve-auto"
        onclick={() =>
          choose("auto_approve", approveAndAutoApprove, "Failed to approve")}
        disabled={loading !== null}
        title="Approve and auto-approve similar requests for {formatDurationShort(
          autoApproveDurationSeconds,
        )}"
      >
        {#if loading === "auto_approve"}
          Approving...
        {:else}
          Approve {formatDurationShort(autoApproveDurationSeconds)}
        {/if}
      </button>
    {/if}
    <button
      class="btn-deny"
      onclick={() => choose("deny", deny, "Failed to deny")}
      disabled={loading !== null}
    >
      {#if loading === "deny"}
        Denying...
      {:else}
        Deny
      {/if}
    </button>
  </div>
</div>

<style>
  .card {
    background-color: var(--color-surface);
    border: 1px solid var(--color-border);
    border-radius: var(--radius);
    padding: 16px;
    margin-bottom: 16px;
  }

  .card.card--gpg_sign {
    border-left: 3px solid var(--color-gpg-sign-border);
  }

  .card.card--delete,
  .card.card--write {
    border-left: 3px solid var(--color-danger);
  }

  .card-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    margin-bottom: 12px;
    gap: 12px;
  }

  .card-title {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .card-identity {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 2px;
  }

  .type-badge {
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    padding: 1px 6px;
    border-radius: var(--radius-sm);
    color: var(--color-text-muted);
    background-color: var(--color-bg);
    border: 1px solid var(--color-border);
  }

  .type-badge--gpg_sign {
    color: var(--color-gpg-sign);
    background-color: var(--color-gpg-sign-bg);
    border-color: var(--color-gpg-sign);
  }

  .type-badge--delete,
  .type-badge--write {
    color: var(--color-danger);
    background-color: color-mix(in srgb, var(--color-danger) 10%, transparent);
    border-color: var(--color-danger);
  }

  .request-id {
    font-size: 11px;
    color: var(--color-text-muted);
    font-family: ui-monospace, "SF Mono", Monaco, monospace;
    opacity: 0.6;
  }

  .session-id {
    font-size: 11px;
    color: var(--color-text-muted);
    font-family: ui-monospace, "SF Mono", Monaco, monospace;
  }

  .item-summary {
    font-weight: 600;
    font-size: 15px;
    color: var(--color-text);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .expires {
    font-size: 12px;
    color: var(--color-warning);
    white-space: nowrap;
  }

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

  .no-criteria,
  .no-items {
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

  .error {
    background-color: rgba(239, 68, 68, 0.1);
    border: 1px solid var(--color-danger);
    border-radius: var(--radius-sm);
    padding: 8px 12px;
    margin-bottom: 12px;
    font-size: 13px;
    color: var(--color-danger);
  }

  .actions {
    display: flex;
    gap: 12px;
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

  .text-block {
    margin-top: 8px;
    padding: 8px 12px;
    background-color: var(--color-bg);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-sm);
    font-size: 12px;
    font-family: ui-monospace, "SF Mono", Monaco, monospace;
    white-space: pre-wrap;
    color: var(--color-text-muted);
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
