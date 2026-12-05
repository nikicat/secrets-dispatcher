import { expect, test } from "@playwright/test";
import {
  startTestBackend,
  type TestBackend,
  historyEntry,
  historyRow,
} from "./fixtures/test-utils.mts";

// These tests verify that request IDs are displayed on pending and history cards.

let backend: TestBackend;

test.beforeAll(async () => {
  backend = await startTestBackend();
});

test.afterAll(async () => {
  await backend.cleanup();
});

test.describe("Request ID on Pending Cards", () => {
  test("pending card shows truncated request ID", async ({ page }) => {
    await backend.authenticate(page);
    const reqId = await backend.createGPGSignRequest({
      repo_name: "id-test-repo",
      commit_msg: "feat: test request id display",
      author: "Dev <dev@example.com> 1700000000 +0000",
      committer: "Dev <dev@example.com> 1700000000 +0000",
      key_id: "IDTEST01",
      changed_files: ["main.go"],
    });

    const card = page.locator(".card--gpg_sign");
    await expect(card).toBeVisible();

    // Request ID element should show first 8 chars of the UUID
    const idEl = card.locator(".request-id");
    await expect(idEl).toBeVisible();
    await expect(idEl).toHaveText(reqId.slice(0, 8));

    // Full ID should be in the title attribute
    await expect(idEl).toHaveAttribute("title", reqId);

    await backend.resolve(reqId, "deny");
  });
});

test.describe("Request ID on History Cards", () => {
  test("history entry shows truncated request ID", async ({ page }) => {
    const fakeId = "abcd1234-5678-9abc-def0-123456789abc";

    await backend.openWithHistory(page, [
      historyEntry("approved", { id: fakeId }),
    ]);

    // History entry should show truncated request ID
    const idEl = page.locator(".history-request-id");
    await expect(idEl).toBeVisible();
    await expect(idEl).toHaveText("abcd1234");
    await expect(idEl).toHaveAttribute("title", fakeId);
  });

  test("history entry from real approval shows request ID", async ({
    page,
  }) => {
    await backend.authenticate(page);
    const reqId = await backend.createGPGSignRequest({
      repo_name: "history-id-repo",
      commit_msg: "feat: history id test",
      author: "Dev <dev@example.com> 1700000000 +0000",
      committer: "Dev <dev@example.com> 1700000000 +0000",
      key_id: "HISTID01",
      changed_files: ["file.go"],
    });

    const card = page.locator(".card--gpg_sign");
    await expect(card).toBeVisible();

    // Deny the request to move it to history
    await card.getByRole("button", { name: "Deny" }).click();
    await expect(card).not.toBeVisible();

    const row = historyRow(page, reqId);
    await expect(row).toBeVisible();

    const idEl = row.locator(".history-request-id");
    await expect(idEl).toBeVisible();
    await expect(idEl).toHaveText(reqId.slice(0, 8));
    await expect(idEl).toHaveAttribute("title", reqId);
  });
});
