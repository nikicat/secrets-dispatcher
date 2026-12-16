import {
  expect,
  test as base,
  type LaunchOptions,
  type Page,
} from "@playwright/test";
import { z } from "zod";
import {
  buildOutput,
  clickInWorker,
  fetchOK,
  HelperProcess,
  pushSubscribed,
  startTestBackend,
  type TestBackend,
  URLText,
} from "./fixtures/test-utils.mts";
import {
  type NotificationAction,
  type RequestID,
  type Requester,
  type Subject,
  Verdict,
} from "../src/lib/types.ts";
import {
  endedBody,
  endedShownFor,
  requestHead,
  serviceWorkerURL,
} from "../src/lib/service-worker.ts";

// A real browser push client shows a pushed request, and its action answers it (ADR 0025).

// The stub's ready record, as the ready type of e2e/pushstub writes it.
const Ready = z.object({
  serverURL: URLText,
  countsURL: URLText,
  holdURL: URLText,
  releaseURL: URLText,
});
type Ready = z.infer<typeof Ready>;

// The stub's counts, as the counts type of e2e/pushstub writes them.
const Counts = z.object({
  hellos: z.int().nonnegative(),
  received: z.int().nonnegative(),
  delivered: z.int().nonnegative(),
});
type Counts = z.infer<typeof Counts>;

// The push service that e2e/pushstub runs, as its ready line reports it.
class PushStub {
  private constructor(private readonly urls: Ready) {}

  /** Parses the stub's ready record to the stub. */
  static readonly readySchema = Ready.transform((urls) => new PushStub(urls));

  /** Firefox prefs that point its push client at the stub and grant notifications. */
  firefoxPrefs(): NonNullable<LaunchOptions["firefoxUserPrefs"]> {
    return {
      "dom.push.enabled": true,
      "dom.push.connection.enabled": true,
      "dom.push.serverURL": this.urls.serverURL.href,
      "dom.push.testing.allowInsecureServerURL": true,
      "permissions.default.desktop-notification": 1,
    };
  }

  /** Returns the stub's counts so far. Errors when the stub refuses. */
  async counts(): Promise<Counts> {
    const res = await fetchOK(this.urls.countsURL);
    return Counts.parse(await res.json());
  }

  /** Runs the given send and returns its result once the stub has received one more push. */
  receiving<T>(send: () => Promise<T>): Promise<T> {
    return this.counting("received", send);
  }

  /** Runs the given send and returns its result once the stub has delivered one more push to a browser. */
  delivering<T>(send: () => Promise<T>): Promise<T> {
    return this.counting("delivered", send);
  }

  /** Holds the stub's pushes while the given function runs, and releases them when it settles. */
  async holding<T>(body: () => Promise<T>): Promise<T> {
    await fetchOK(this.urls.holdURL, { method: "POST" });
    try {
      return await body();
    } finally {
      await fetchOK(this.urls.releaseURL, { method: "POST" });
    }
  }

  private async counting<T>(
    count: keyof Counts,
    send: () => Promise<T>,
  ): Promise<T> {
    const before = (await this.counts())[count];
    const result = await send();
    await expect
      .poll(async () => (await this.counts())[count])
      .toBeGreaterThan(before);
    return result;
  }
}

const test = base.extend<
  { persistentPage: Page },
  { pushStub: PushStub; backend: TestBackend }
>({
  pushStub: [
    // eslint-disable-next-line no-empty-pattern -- Playwright reads a fixture's dependencies from this pattern
    async ({}, use) => {
      const stub = await HelperProcess.start({
        path: buildOutput("pushstub"),
        readyOn: "stdout",
        readySchema: PushStub.readySchema,
      });
      try {
        await use(stub.ready);
      } finally {
        await stub.stop();
      }
    },
    { scope: "worker" },
  ],
  launchOptions: [
    async ({ launchOptions, pushStub }, use) =>
      use({
        ...launchOptions,
        firefoxUserPrefs: {
          ...launchOptions.firefoxUserPrefs,
          ...pushStub.firefoxPrefs(),
        },
      }),
    { scope: "worker" },
  ],
  backend: [
    // eslint-disable-next-line no-empty-pattern -- Playwright reads a fixture's dependencies from this pattern
    async ({}, use) => {
      const backend = await startTestBackend();
      try {
        await use(backend);
      } finally {
        await backend.cleanup();
      }
    },
    { scope: "worker" },
  ],
  // Firefox records a shown notification under its origin and container, but looks it up without
  // the container. In the container that each new context gets, every push then counts as showing nothing.
  persistentPage: async ({ playwright, launchOptions }, use, testInfo) => {
    const context = await playwright.firefox.launchPersistentContext(
      testInfo.outputPath("profile"),
      launchOptions,
    );
    try {
      await use(context.pages()[0] ?? (await context.newPage()));
    } finally {
      await context.close();
    }
  },
});

// Only Firefox lets a test point its push client at another push service.
test.skip(({ browserName }) => browserName !== "firefox");

// Opens the web UI, logs in and returns once the backend has the page's push subscription.
async function subscribe(
  page: Page,
  backend: TestBackend,
  pushStub: PushStub,
): Promise<void> {
  await page.goto(backend.url);
  await page.evaluate(async (url) => {
    const registration = await navigator.serviceWorker.register(url);
    void registration.pushManager.getSubscription();
  }, serviceWorkerURL);
  // Firefox loses a subscribe made before its push client says hello (task Tbe6wg).
  await expect
    .poll(async () => (await pushStub.counts()).hellos)
    .toBeGreaterThan(0);
  const subscribed = pushSubscribed(page);
  await backend.authenticate(page);
  await subscribed;
}

declare global {
  interface Notification {
    readonly actions: readonly NotificationAction[];
  }
}

// What a shown notification carries.
interface Shown {
  title: string;
  body: string;
  actions: string[];
}

// Returns the service worker's notifications for the request.
function notifications(page: Page, id: RequestID): Promise<Shown[]> {
  return page.evaluate(async (tag) => {
    const registration = await navigator.serviceWorker.ready;
    return (await registration.getNotifications({ tag })).map((n) => ({
      title: n.title,
      body: n.body,
      actions: n.actions.map((a) => a.action),
    }));
  }, id);
}

// Joins a process chain's names, as procutil.JoinChain does.
const chainSeparator = " ← ";

// Returns the requester's subject with each process by its name, as approval.Requester.Subject writes it.
function subjectOf(r: Requester): Subject {
  const chain = r.process_chain ?? [];
  return chain.length > 0
    ? chain.map((p) => p.name).join(chainSeparator)
    : r.name;
}

// How long the test gives the worker to show a push that was already delivered, in milliseconds.
const watchedFor = 3_000;
// How often the test looks for a notification while it watches, in milliseconds.
const watchInterval = 250;

// Expects that the worker shows no notification for the request while the test watches.
async function expectNoneShown(page: Page, id: RequestID): Promise<void> {
  const until = Date.now() + watchedFor;
  while (Date.now() < until) {
    expect(await notifications(page, id)).toEqual([]);
    await page.waitForTimeout(watchInterval);
  }
}

// Returns the endpoint of the worker's push subscription, or undefined when it has none.
function endpoint(page: Page): Promise<string | undefined> {
  return page.evaluate(async () => {
    const registration = await navigator.serviceWorker.ready;
    return (await registration.pushManager.getSubscription())?.endpoint;
  });
}

// Firefox drops a subscription after this many pushes that show nothing (ADR 0025).
const firefoxQuota = 16;
// One request more than the quota covers, since each request sends two pushes.
const requests = firefoxQuota / 2 + 1;

test("the worker shows a pushed request with its actions, and a click on an action closes it and answers it", async ({
  page,
  backend,
  pushStub,
}) => {
  await subscribe(page, backend, pushStub);

  const id = await backend.createGPGSignRequest();
  const { action, target, requester } = (await backend.pending()).find(
    (r) => r.id === id,
  )!;
  await expect
    .poll(() => notifications(page, id))
    .toEqual([
      {
        title: action,
        body: requestHead(target, subjectOf(requester)),
        actions: Verdict.options,
      },
    ]);

  await clickInWorker(page, { click: { id, action: "approve" } });

  await backend.expectAnswered(page, id, "approve");
  await expect.poll(() => notifications(page, id)).toEqual([]);
});

test("an answer given in the page closes the request's pushed notification", async ({
  page,
  backend,
  pushStub,
}) => {
  await subscribe(page, backend, pushStub);

  const id = await backend.createGPGSignRequest();
  await expect.poll(async () => (await notifications(page, id)).length).toBe(1);

  await page.getByRole("button", { name: "Approve", exact: true }).click();

  await backend.expectAnswered(page, id, "approve");
  await expect.poll(() => notifications(page, id)).toEqual([]);
});

test("a request answered in the page before its push arrives shows no notification", async ({
  page,
  backend,
  pushStub,
}) => {
  await subscribe(page, backend, pushStub);

  // The backend sends the created push once its delay passes, and the stub keeps it from the browser until the answer.
  const id = await pushStub.delivering(() =>
    pushStub.holding(async () => {
      const id = await pushStub.receiving(() => backend.createGPGSignRequest());
      await page.getByRole("button", { name: "Approve", exact: true }).click();
      await backend.expectAnswered(page, id, "approve");
      return id;
    }),
  );

  await expectNoneShown(page, id);
});

test("a request answered outside this session shows as ended, then closes", async ({
  page,
  backend,
  pushStub,
}) => {
  await subscribe(page, backend, pushStub);

  const id = await backend.createGPGSignRequest();
  const { action } = (await backend.pending()).find((r) => r.id === id)!;
  await expect.poll(async () => (await notifications(page, id)).length).toBe(1);

  // The backend's own token answers, so this browser's session gets the ended push.
  await backend.resolve(id, "approve");

  await expect
    .poll(() => notifications(page, id))
    .toEqual([{ title: action, body: endedBody, actions: [] }]);
  // Twice the time the worker keeps it, as slack for a slow push.
  await expect
    .poll(() => notifications(page, id), { timeout: 2 * endedShownFor })
    .toEqual([]);
});

test("requests that end do not spend the subscription", async ({
  backend,
  pushStub,
  persistentPage: page,
}, testInfo) => {
  test.setTimeout(testInfo.timeout + requests * endedShownFor);
  await subscribe(page, backend, pushStub);
  const before = await endpoint(page);
  // While a tab shows the site, Firefox resets the count on every push.
  await page.goto("about:blank");

  for (let i = 0; i < requests; i++) {
    const id = await pushStub.delivering(() => backend.createGPGSignRequest());
    await pushStub.delivering(() => backend.resolve(id, "approve"));
    // Waits out Firefox's check of the ended push.
    await page.waitForTimeout(endedShownFor);
  }

  // The worker's own script is a page of the site that does not subscribe again.
  await page.goto(new URL(serviceWorkerURL, backend.url).href);
  expect(await endpoint(page)).toBe(before);
});
