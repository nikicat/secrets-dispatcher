<script lang="ts">
  import type { Choice, PendingRequest, RequestID } from "./types";
  import { autoApproveRule, typeLabel } from "./payload";
  import { approve, approveAndAutoApprove, deny, ApiError } from "./api";
  import ProcessChain from "./ProcessChain.svelte";
  import RequestPayload from "./RequestPayload.svelte";
  import { displayPID, requesterText } from "./requester";

  interface Props {
    request: PendingRequest;
    autoApproveDurationSeconds: number;
  }

  let { request, autoApproveDurationSeconds }: Props = $props();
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
    } catch (e) {
      error = e instanceof ApiError ? e.message : fallback;
    } finally {
      loading = null;
    }
  }
</script>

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
      {#if request.description}
        <span class="item-description">{request.description}</span>
      {/if}
      <ProcessChain
        chain={request.requester.process_chain ?? []}
        fallbackText={requesterText(request.requester)}
      />
    </div>
    <span class="expires">Expires: {timeLeft}</span>
  </div>

  <div class="card-payload"><RequestPayload {request} /></div>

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

  .card-payload {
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
    font-family: var(--font-mono);
    opacity: 0.6;
  }

  .session-id {
    font-size: 11px;
    color: var(--color-text-muted);
    font-family: var(--font-mono);
  }

  .item-summary {
    font-weight: 600;
    font-size: 15px;
    color: var(--color-text);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .item-description {
    font-size: 13px;
    color: var(--color-text-muted);
    white-space: pre-line;
    overflow-wrap: anywhere;
  }

  .expires {
    font-size: 12px;
    color: var(--color-warning);
    white-space: nowrap;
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
</style>
