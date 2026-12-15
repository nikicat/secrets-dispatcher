// smell: repeats tsconfig.sw.json's lib, kept since editors open sw.ts with no tsconfig.
// Fix when tsconfig.json references tsconfig.sw.json.
/// <reference lib="webworker" />
// Shows each pushed request as a notification whose actions answer it
// (ADR 0025).
import { approve, deny } from "./lib/api";
import type {
  ClickMessage,
  NotificationAction,
  PushMessage,
  RequestID,
  Verdict,
} from "./lib/types";

declare const self: ServiceWorkerGlobalScope;

type PushKind = PushMessage["event"];
type PushOf<E extends PushKind> = Extract<PushMessage, { event: E }>;

declare global {
  // TypeScript's lib leaves out the actions that a service worker's
  // notification takes.
  interface NotificationOptions {
    actions?: NotificationAction[];
  }
}

// The verdicts that a notification offers as its actions (ADR 0025).
const verdicts: {
  [V in Verdict]: { action: V; title: string; answer: typeof approve };
} = {
  approve: { action: "approve", title: "Approve", answer: approve },
  deny: { action: "deny", title: "Deny", answer: deny },
};
const actions: NotificationAction[] = Object.values(verdicts).map(
  ({ action, title }) => ({ action, title }),
);

// Returns the verdict that the action names. A tap on the notification itself
// names none.
function verdictOf(action: string | undefined): Verdict | undefined {
  return action !== undefined && Object.hasOwn(verdicts, action)
    ? (action as Verdict)
    : undefined;
}

self.addEventListener("install", () => void self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("push", (e) => {
  const m = e.data?.json() as PushMessage | undefined;
  if (m !== undefined) e.waitUntil(dispatch(m));
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(click(e.notification.tag, verdictOf(e.action)));
});

self.addEventListener("message", (e) => {
  const m = e.data as ClickMessage;
  if (m?.click !== undefined)
    e.waitUntil(click(m.click.id, verdictOf(m.click.action)));
});

// Shows a created request, and says when it ends (ADR 0025).
const onPush: { [E in PushKind]: (m: PushOf<E>) => Promise<void> } = {
  created: (m) =>
    self.registration.showNotification(m.action ?? "New request", {
      body: m.requester,
      tag: m.id,
      requireInteraction: true,
      actions,
    }),
  ended: async (m) => {
    const [shown] = await self.registration.getNotifications({ tag: m.id });
    await self.registration.showNotification(
      shown?.title ?? "Approval request",
      {
        body: "Approval request ended",
        tag: m.id,
        silent: true,
      },
    );
    setTimeout(() => void close(m.id), endedShownFor);
  },
};

// How long the notification of an ended request stays (ADR 0025).
const endedShownFor = 5_000;

async function close(tag: string): Promise<void> {
  for (const n of await self.registration.getNotifications({ tag })) n.close();
}

function dispatch<E extends PushKind>(m: PushOf<E> & { event: E }) {
  return onPush[m.event](m);
}

// Answers the request with the given verdict. Opens the request in the web UI
// instead when there is no verdict or the answer fails (ADR 0025).
async function click(id: RequestID, verdict?: Verdict): Promise<void> {
  if (verdict !== undefined) {
    try {
      await verdicts[verdict].answer(id);
      return;
    } catch {
      // The opened page says why, such as an ended request or an expired session.
    }
  }
  await self.clients.openWindow(`/?request=${encodeURIComponent(id)}`);
}
