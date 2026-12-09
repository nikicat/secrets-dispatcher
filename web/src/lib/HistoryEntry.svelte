<script lang="ts">
  import { untrack } from "svelte";
  import type {
    HistoryEntry as HistoryEntryType,
    MadeRule,
    RequestID,
    Resolution,
    Timestamp,
  } from "./types";
  import ProcessChain from "./ProcessChain.svelte";
  import PropsTable, { type Rows } from "./PropsTable.svelte";
  import RequestPayload from "./RequestPayload.svelte";
  import RuleDurationSelect, {
    ruleDuration,
  } from "./RuleDurationSelect.svelte";
  import type { RuleDuration } from "./settings";
  import { ruleToAdd, isMadeFrom, secretObjects, typeLabel } from "./payload";
  import { requesterText } from "./requester";

  interface Props {
    entry: HistoryEntryType;
    count?: number;
    // True if the details start open. False otherwise.
    open?: boolean;
    tick: number;
    madeRules: MadeRule[];
    formatTime: (dateString: Timestamp) => string;
    toggleTimeFormat: () => void;
    onAddRule: (requestId: RequestID, duration: RuleDuration) => void;
  }

  let {
    entry,
    count = 1,
    open = false,
    tick,
    madeRules,
    formatTime,
    toggleTimeFormat,
    onAddRule,
  }: Props = $props();

  // The user toggles it; a change of props does not reset it.
  let detailsOpen = $state(untrack(() => open));

  const resolutionClasses: Record<Resolution, string> = {
    approved: "resolution-approved",
    denied: "resolution-denied",
    refused: "resolution-denied",
    ignored: "resolution-ignored",
    expired: "resolution-other",
    cancelled: "resolution-other",
  };

  type Attributes = Record<string, string>;

  // Mirrors approval.Decider.Label.
  const deciderLabel = $derived.by(() => {
    switch (entry.by.kind) {
      case "user":
        return `via ${entry.by.surface}`;
      case "rule":
        return `rule ${entry.by.rule}`;
      default:
        return entry.by.name;
    }
  });
  const request = $derived(entry.request);
  const firstItem = $derived(secretObjects(request).at(0));

  function nonEmpty(attrs: Attributes | undefined): Attributes | undefined {
    return attrs && Object.keys(attrs).length > 0 ? attrs : undefined;
  }

  const rows: Rows = $derived({
    process: request.requester.name || undefined,
    collection: firstItem?.collection,
    ...((request.type === "search"
      ? nonEmpty(request.data.attributes)
      : undefined) ?? nonEmpty(firstItem?.attributes)),
  });

  const hasMatchingRule = $derived.by(() => {
    const rule = ruleToAdd(request);
    return !!rule && madeRules.some((r) => isMadeFrom(r, rule));
  });
</script>

<li class="history-entry">
  <div class="history-entry-header">
    <div class="history-entry-badges">
      <span class="history-type history-type--{request.type}">
        {typeLabel(request.type)}
      </span>
      <span class="history-resolution {resolutionClasses[entry.resolution]}"
        >{entry.resolution}</span
      >
      <span class="history-decider">{deciderLabel}</span>
      {#if count > 1}
        <span class="history-count">&times;{count}</span>
      {/if}
      <span class="history-request-id" title={request.id}
        >{request.id.slice(0, 8)}</span
      >
    </div>
    <button class="history-time clickable" onclick={toggleTimeFormat}
      >{(void tick, formatTime(entry.resolved_at))}</button
    >
  </div>
  <div class="history-entry-details">
    <span class="history-items">{request.summary}</span>
    <ProcessChain
      chain={request.requester.process_chain ?? []}
      fallbackText={requesterText(request.requester)}
    />
  </div>
  <PropsTable {rows} />
  <details class="history-details disclosure" bind:open={detailsOpen}>
    <summary>Details</summary>
    <RequestPayload {request} />
    <PropsTable
      rows={{
        rule: entry.by.kind === "rule" ? entry.by.rule : undefined,
        resolved: new Date(entry.resolved_at).toLocaleString(),
      }}
    />
    {#if request.type === "http_request" && request.data.draft}
      <h4>Declare the operation</h4>
      <h4>
        Under <code>serve.http_apis</code> ›
        <code>{request.data.draft.api}</code>
        ›
        <code>operations</code>
      </h4>
      <pre class="text-block draft-yaml">{request.data.draft.operation}</pre>
      <h4>Under <code>serve.rules</code></h4>
      <pre class="text-block draft-yaml">{request.data.draft.rule}</pre>
    {/if}
  </details>
  {#if entry.resolution === "cancelled" && ruleToAdd(request)}
    <div class="add-rule">
      <button
        class="btn-add-rule"
        onclick={() => onAddRule(request.id, ruleDuration.value)}
        title="Approve similar requests for {ruleDuration.value}"
        >{hasMatchingRule ? "Extend rule" : "Add rule"}</button
      >
      <RuleDurationSelect />
    </div>
  {/if}
</li>

<style>
  .history-entry {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 12px;
    background-color: var(--color-surface);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-sm);
    margin-bottom: 8px;
  }

  .history-entry:last-child {
    margin-bottom: 0;
  }

  .history-entry-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
  }

  .history-entry-badges {
    display: flex;
    gap: 6px;
    align-items: center;
  }

  .history-resolution {
    font-size: 12px;
    font-weight: 600;
    text-transform: uppercase;
    padding: 2px 8px;
    border-radius: var(--radius-sm);
  }

  .history-type {
    font-size: 11px;
    font-weight: 500;
    text-transform: uppercase;
    padding: 2px 6px;
    border-radius: var(--radius-sm);
    color: var(--color-text-muted);
    background-color: var(--color-bg);
    border: 1px solid var(--color-border);
  }

  .history-type--gpg_sign {
    color: var(--color-gpg-sign);
    border-color: var(--color-gpg-sign);
    background-color: var(--color-gpg-sign-bg);
  }

  .history-type--delete,
  .history-type--write {
    color: var(--color-danger);
    border-color: var(--color-danger);
    background-color: color-mix(in srgb, var(--color-danger) 10%, transparent);
  }

  .resolution-approved {
    color: var(--color-success);
    background-color: rgba(34, 197, 94, 0.1);
  }

  .history-details h4 {
    margin: 8px 0 4px;
    font-size: 12px;
  }

  .draft-yaml {
    margin: 0;
    color: inherit;
  }

  .resolution-denied {
    color: var(--color-danger);
    background-color: rgba(239, 68, 68, 0.1);
  }

  .history-decider {
    font-size: 11px;
    color: var(--color-text-muted);
  }

  .resolution-ignored {
    color: var(--color-text-muted);
    background-color: var(--color-bg);
  }

  .resolution-other {
    color: var(--color-text-muted);
    background-color: var(--color-bg);
  }

  .history-count {
    font-size: 12px;
    font-weight: 600;
    color: var(--color-primary);
    background-color: rgba(59, 130, 246, 0.1);
    padding: 2px 6px;
    border-radius: var(--radius-sm);
  }

  .history-request-id {
    font-size: 11px;
    font-family: var(--font-mono);
    color: var(--color-text-muted);
    opacity: 0.6;
  }

  .history-time {
    font-size: 12px;
    color: var(--color-text-muted);
  }

  .history-time.clickable {
    background: none;
    border: none;
    padding: 0;
    font: inherit;
    cursor: pointer;
  }

  .history-time.clickable:hover {
    color: var(--color-text);
    text-decoration: underline;
  }

  .history-entry-details {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .history-items {
    font-size: 14px;
    font-weight: 500;
    color: var(--color-text);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .add-rule {
    display: flex;
    gap: 4px;
    margin-top: 6px;
  }

  .btn-add-rule {
    padding: 4px 10px;
    font-size: 12px;
    font-weight: 500;
    color: var(--color-primary);
    background: transparent;
    border: 1px solid var(--color-primary);
    border-radius: var(--radius-sm);
    cursor: pointer;
  }

  .btn-add-rule:hover {
    background-color: rgba(59, 130, 246, 0.1);
  }
</style>
