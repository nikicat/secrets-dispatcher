import { expect, test } from "@playwright/test";
import { expectConnected, startTestBackend } from "./fixtures/test-utils.mts";

// These tests verify the version mismatch auto-reload and the session across
// daemon restarts. A restart ends every session, so the reload is tested by
// rewriting the snapshot version instead.

test.describe("Sessions Across Restart", () => {
  test("restart revokes browser session; fresh login recovers", async ({
    page,
  }) => {
    const backend = await startTestBackend({ version: "version_aaa1" });

    try {
      await backend.authenticate(page);
      await expect(page.getByText("No pending requests")).toBeVisible();

      let reloadCount = 0;
      page.on("load", () => {
        reloadCount++;
      });

      // Restart with a different version. The session set is in-memory, so
      // the page's session dies with the old process; the version bump is
      // invisible to the page because the WS can no longer authenticate.
      await backend.restart({ version: "version_bbb2" });

      await expect(page.getByText("Authentication Required")).toBeVisible({
        timeout: 15000,
      });
      expect(reloadCount).toBe(0);

      await backend.authenticate(page);
      await expect(page.getByText("No pending requests")).toBeVisible();
    } finally {
      await backend.cleanup();
    }
  });
});

test.describe("Version Mismatch Auto-Reload", () => {
  test("reloads on version change across reconnects, not on match", async ({
    page,
  }) => {
    const backend = await startTestBackend({ version: "real_version" });

    try {
      // The first two connections report the same version, the third a new one.
      const versions = ["", "", "version_new"];
      let snapshots = 0;
      const toPage = await backend.openWith(page, {
        rewrite: (snapshot) => ({
          ...snapshot,
          version: versions[Math.min(snapshots++, versions.length - 1)],
        }),
      });
      await expect(page.getByText("No pending requests")).toBeVisible();

      let reloadCount = 0;
      page.on("load", () => {
        reloadCount++;
      });

      // Force a reconnect with the SAME version — no reload expected.
      toPage.drop();
      await expectConnected(page, { timeout: 15000 });
      await page.waitForTimeout(1000);
      expect(reloadCount).toBe(0);

      // Force a reconnect with a DIFFERENT version — the page must reload.
      const reloadPromise = page.waitForEvent("load", { timeout: 15000 });
      toPage.drop();
      await reloadPromise;

      // After reload the session cookie is still valid (no restart happened),
      // so the page comes back up authenticated.
      await expect(page.getByText("No pending requests")).toBeVisible();
    } finally {
      await backend.cleanup();
    }
  });

  test("WebSocket snapshot includes version field", async ({ page }) => {
    const backend = await startTestBackend({ version: "test_version" });

    try {
      let version: string | undefined;
      await backend.openWith(page, {
        rewrite: (snapshot) => {
          version = snapshot.version;
          return snapshot;
        },
      });
      expect(version).toBe("test_version");
    } finally {
      await backend.cleanup();
    }
  });
});
