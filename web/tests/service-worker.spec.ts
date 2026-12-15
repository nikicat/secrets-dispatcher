import { expect, test, type Page } from "@playwright/test";
import {
  historyRow,
  startTestBackend,
  type TestBackend,
} from "./fixtures/test-utils.mts";
import type { ClickMessage } from "../src/sw.ts";
import { serviceWorkerURL } from "../src/lib/service-worker.ts";

// The service worker answers a request from a notification's action (ADR 0025).
// A test cannot click a notification, so it sends the worker the click.

let backend: TestBackend;

test.beforeAll(async () => {
  backend = await startTestBackend();
});

test.afterAll(async () => {
  await backend.cleanup();
});

// Registers the worker in the logged-in page and sends it the click.
async function clickInWorker(page: Page, click: ClickMessage): Promise<void> {
  await page.evaluate(
    async ({ message, url }) => {
      await navigator.serviceWorker.register(url);
      const registration = await navigator.serviceWorker.ready;
      registration.active!.postMessage(message);
    },
    { message: click, url: serviceWorkerURL },
  );
}

for (const action of ["approve", "deny"] as const) {
  test(`the ${action} action answers the request`, async ({ page }) => {
    await backend.authenticate(page);
    const id = await backend.createGPGSignRequest({}, "sw-test");

    await clickInWorker(page, { click: { id, action } });

    await expect
      .poll(async () => (await backend.pending()).map((r) => r.id))
      .not.toContain(id);
    await expect(historyRow(page, id)).toContainText(
      action === "approve" ? /approved/i : /denied/i,
    );
  });
}
