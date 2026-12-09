<script lang="ts">
  import type { GPGSignInfo } from "./types";
  import { signerLabels } from "./payload";

  let { info }: { info: GPGSignInfo } = $props();

  // Changed files listed before the rest fold under "more files".
  const shownFiles = 5;

  // Returns the message without its subject line. Undefined when nothing
  // follows the subject.
  function commitBody(msg: string): string | undefined {
    const body = msg.split("\n").slice(1).join("\n").replace(/^\n/, "");
    return body.trimEnd() || undefined;
  }

  const body = $derived(commitBody(info.commit_msg));
</script>

<div class="gpg-sign-content">
  <div class="commit-meta">
    {#if info.kind === "tag" && info.tag_name}
      <div class="meta-row">
        <span class="meta-label">Tag</span>
        <span class="meta-value">{info.tag_name}</span>
      </div>
    {/if}
    <div class="meta-row">
      <span class="meta-label">{signerLabels[info.kind]}</span>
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

  {#if body}
    <details class="commit-body-toggle disclosure">
      <summary>Show full message</summary>
      <pre class="text-block commit-body">{body}</pre>
    </details>
  {/if}

  {#if info.changed_files?.length}
    <div class="changed-files">
      <span class="section-label"
        >Changed files ({info.changed_files.length})</span
      >
      {#each info.changed_files.slice(0, shownFiles) as file}
        <div class="file-path mono">{file}</div>
      {/each}
      {#if info.changed_files.length > shownFiles}
        <details class="disclosure">
          <summary>{info.changed_files.length - shownFiles} more files</summary>
          {#each info.changed_files.slice(shownFiles) as file}
            <div class="file-path mono">{file}</div>
          {/each}
        </details>
      {/if}
    </div>
  {/if}

  <details class="secondary-meta disclosure">
    <summary>More details</summary>
    {#if info.committer && info.committer !== info.author}
      <div>Committer: {info.committer}</div>
    {/if}
    {#if info.parent_hash}
      <div class="mono">Parent: {info.parent_hash}</div>
    {/if}
  </details>
</div>

<style>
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
    font-family: var(--font-mono);
    font-size: 12px;
  }

  .commit-body-toggle {
    margin-bottom: 12px;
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
    padding-top: 4px;
  }

  .secondary-meta {
    font-size: 12px;
    color: var(--color-text-muted);
  }

  .secondary-meta div {
    padding: 2px 0;
  }
</style>
