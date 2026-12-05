<script lang="ts">
  import type { ComponentProps } from "svelte";
  import type {
    HistoryEntry as HistoryEntryType,
    AutoApproveRule,
  } from "./types";
  import ProcessChain from "./ProcessChain.svelte";
  import PropsTable from "./PropsTable.svelte";
  import {
    autoApproveScope,
    scopeEqual,
    secretObjects,
    typeLabel,
  } from "./payload";
  import { requesterText } from "./requester";

  interface Props {
    entry: HistoryEntryType;
    count?: number;
    tick: number;
    autoApproveRules: AutoApproveRule[];
    formatTime: (dateString: string) => string;
    toggleTimeFormat: () => void;
    onAutoApprove: (requestId: string) => void;
  }

  let {
    entry,
    count = 1,
    tick,
    autoApproveRules,
    formatTime,
    toggleTimeFormat,
    onAutoApprove,
  }: Props = $props();

  function resolutionClass(resolution: string): string {
    switch (resolution) {
      case "approved":
        return "resolution-approved";
      case "denied":
        return "resolution-denied";
      case "auto_approved":
        return "resolution-auto-approved";
      case "ignored":
        return "resolution-ignored";
      default:
        return "resolution-other";
    }
  }

  type Attributes = Record<string, string>;

  const request = $derived(entry.request);
  const firstItem = $derived(secretObjects(request).at(0));

  function nonEmpty(attrs: Attributes | undefined): Attributes | undefined {
    return attrs && Object.keys(attrs).length > 0 ? attrs : undefined;
  }

  const tableProps: ComponentProps<typeof PropsTable> = $derived({
    process: request.requester.name || undefined,
    collection: firstItem?.collection,
    attributes:
      (request.type === "search"
        ? nonEmpty(request.data.attributes)
        : undefined) ?? nonEmpty(firstItem?.attributes),
  });

  const hasMatchingRule = $derived.by(() => {
    const scope = autoApproveScope(request);
    return !!scope && autoApproveRules.some((r) => scopeEqual(r, scope));
  });
</script>

<li class="history-entry">
  <div class="history-entry-header">
    <div class="history-entry-badges">
      <span class="history-type history-type--{entry.request.type}">
        {typeLabel(entry.request.type)}
      </span>
      <span class="history-resolution {resolutionClass(entry.resolution)}"
        >{entry.resolution}</span
      >
      {#if count > 1}
        <span class="history-count">&times;{count}</span>
      {/if}
      <span class="history-request-id" title={entry.request.id}
        >{entry.request.id.slice(0, 8)}</span
      >
    </div>
    <button class="history-time clickable" onclick={toggleTimeFormat}
      >{(void tick, formatTime(entry.resolved_at))}</button
    >
  </div>
  <div class="history-entry-details">
    <span class="history-items">{entry.request.summary}</span>
    <ProcessChain
      chain={entry.request.requester.process_chain ?? []}
      fallbackText={requesterText(entry.request.requester)}
    />
  </div>
  <PropsTable {...tableProps} />
  {#if entry.resolution === "cancelled" && autoApproveScope(request)}
    <button
      class="btn-auto-approve"
      onclick={() => onAutoApprove(entry.request.id)}
      >{hasMatchingRule
        ? "Reset auto-approve timer"
        : "Auto-approve similar"}</button
    >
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

  .resolution-denied {
    color: var(--color-danger);
    background-color: rgba(239, 68, 68, 0.1);
  }

  .resolution-auto-approved {
    color: var(--color-primary);
    background-color: rgba(59, 130, 246, 0.1);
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
    font-family: ui-monospace, "SF Mono", Monaco, monospace;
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

  .btn-auto-approve {
    margin-top: 6px;
    padding: 4px 10px;
    font-size: 12px;
    font-weight: 500;
    color: var(--color-primary);
    background: transparent;
    border: 1px solid var(--color-primary);
    border-radius: var(--radius-sm);
    cursor: pointer;
  }

  .btn-auto-approve:hover {
    background-color: rgba(59, 130, 246, 0.1);
  }
</style>
