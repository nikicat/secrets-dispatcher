import { test } from "@playwright/test";
import {
  clickInWorker,
  startTestBackend,
  type TestBackend,
} from "./fixtures/test-utils.mts";
import { Verdict } from "../src/lib/types.ts";

// The service worker answers a request from a notification's action (ADR 0025).

let backend: TestBackend;

test.beforeAll(async () => {
  backend = await startTestBackend();
});

test.afterAll(async () => {
  await backend.cleanup();
});

for (const verdict of Verdict.options) {
  test(`the ${verdict} action answers the request`, async ({ page }) => {
    await backend.authenticate(page);
    const id = await backend.createGPGSignRequest({}, "sw-test");

    await clickInWorker(page, { click: { id, action: verdict } });

    await backend.expectAnswered(page, id, verdict);
  });
}
