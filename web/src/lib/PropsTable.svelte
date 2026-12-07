<script module lang="ts">
  // What a row shows: a field such as "process", or a parameter's name.
  export type RowLabel = string;
  // The rows of a table, each label with its text. A row whose text is
  // undefined is left out.
  export type Rows = Partial<Record<RowLabel, string>>;
</script>

<script lang="ts">
  let { rows }: { rows: Rows } = $props();

  const shown = $derived(
    Object.entries(rows).filter(
      (row): row is [RowLabel, string] => row[1] !== undefined,
    ),
  );
</script>

{#if shown.length > 0}
  <table class="props-table">
    <tbody>
      {#each shown as [key, value]}
        <tr><td class="prop-key">{key}</td><td>{value}</td></tr>
      {/each}
    </tbody>
  </table>
{/if}

<style>
  .props-table {
    width: 100%;
    font-size: 12px;
    border-collapse: collapse;
  }

  .props-table td {
    padding: 1px 0;
    vertical-align: top;
    color: var(--color-text);
    word-break: break-all;
  }

  .prop-key {
    color: var(--color-text-muted);
    opacity: 0.7;
    white-space: nowrap;
    padding-right: 8px !important;
    width: 1%;
    text-align: right;
  }
</style>
