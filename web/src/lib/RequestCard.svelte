<script lang="ts">
  import type { Choice, PendingRequest, RequestID } from "./types";
  import { headline, ruleToAdd, typeLabel } from "./payload";
  import { approve, approveAndAddRule, deny, failureMessage } from "./api";
  import ProcessChain from "./ProcessChain.svelte";
  import RequestPayload from "./RequestPayload.svelte";
  import RuleDurationSelect, {
    ruleDuration,
  } from "./RuleDurationSelect.svelte";
  import { displayPID, requesterText } from "./requester";
  import { closeNotifications } from "./service-worker";

  interface Props {
    request: PendingRequest;
  }

  let { request }: Props = $props();
  const pid = $derived(displayPID(request.requester));

  // The choice whose call is running.
  let loading = $state<Choice["id"] | null>(null);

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
      // An answer given in the page closes the request's notification itself (ADR 0025).
      void navigator.serviceWorker
        ?.getRegistration()
        .then((r) => r && closeNotifications(r, request.id));
    } catch (e) {
      error = failureMessage(e, fallback);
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
          {typeLabel(request)}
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
      <span class="item-headline">
        {headline(request)}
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
    <div class="action-error">{error}</div>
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
    {#if ruleToAdd(request)}
      <span class="approve-rule">
        <button
          class="btn-approve-rule"
          onclick={() =>
            choose(
              "add_rule",
              (id) => approveAndAddRule(id, ruleDuration.value),
              "Failed to approve",
            )}
          disabled={loading !== null}
          title="Approve, and approve similar requests for {ruleDuration.value}"
        >
          {#if loading === "add_rule"}
            Approving...
          {:else}
            Approve + rule
          {/if}
        </button>
        <RuleDurationSelect disabled={loading !== null} />
      </span>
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

  .item-headline {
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

  .actions {
    display: flex;
    gap: 12px;
  }

  .approve-rule {
    display: flex;
    gap: 4px;
  }
</style>
