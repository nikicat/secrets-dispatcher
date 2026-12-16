// smell: repeats tsconfig.sw.json's lib, kept since editors open sw.ts with no tsconfig.
// Fix when tsconfig.json references tsconfig.sw.json.
/// <reference lib="webworker" />
// For each pushed request that is unanswered, shows a notification whose
// actions answer it (ADR 0025).
import { approve, deny } from "./lib/api";
import { JSONText, parseReceived } from "./lib/json";
import {
  answeredRequests,
  approvalRequest,
  endedBody,
  endedShownFor,
  RequestNotifications,
  requestHead,
} from "./lib/service-worker";
import {
  ClickMessage,
  type NotificationAction,
  PushMessage,
  type RequestID,
  Verdict,
} from "./lib/types";

declare const self: ServiceWorkerGlobalScope;

const notifications = new RequestNotifications(self.registration);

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

self.addEventListener("install", () => void self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("push", (e) => {
  const m = parseReceived("push", JSONText.pipe(PushMessage), e.data?.text());
  if (m !== undefined) e.waitUntil(dispatch(m));
});

self.addEventListener("notificationclick", (e) => {
  // A tap on the notification itself names no verdict.
  e.waitUntil(
    click(
      RequestNotifications.requestOf(e.notification),
      Verdict.safeParse(e.action).data,
    ),
  );
});

self.addEventListener("message", (e) => {
  const m = parseReceived("message", ClickMessage, e.data);
  if (m !== undefined) e.waitUntil(click(m.click.id, m.click.action));
});

// An unanswered request's notification stays until just after the request
// ends, since browsers police pushes that show nothing (ADR 0025).
const onPush: { [E in PushKind]: (m: PushOf<E>) => Promise<void> } = {
  // Shows nothing for a request that a page of this browser answered, since a
  // created push may arrive after the answer (ADR 0025).
  created: async (m) => {
    if (await answeredRequests.has(m.id)) return;
    await notifications.show(m.id, m.action ?? approvalRequest, {
      body: requestHead(m.target, m.subject),
      requireInteraction: true,
      actions,
    });
  },
  ended: async (m) => {
    await showEnded(m.id);
    // The close is not awaited, since Chrome checks once the push is handled (ADR 0025).
    setTimeout(() => void notifications.close(m.id), endedShownFor);
  },
};

async function showEnded(id: RequestID): Promise<void> {
  const [shown] = await notifications.shown(id);
  await notifications.show(id, shown?.title ?? approvalRequest, {
    body: endedBody,
    silent: true,
  });
}

function dispatch<E extends PushKind>(m: PushOf<E> & { event: E }) {
  return onPush[m.event](m);
}

// Closes the request's notifications, and answers it without waiting for the close.
async function click(id: RequestID, verdict?: Verdict): Promise<void> {
  await Promise.all([notifications.close(id), answer(id, verdict)]);
}

// Answers the request with the given verdict. Opens the request in the web UI
// instead when there is no verdict or the answer fails (ADR 0025).
async function answer(id: RequestID, verdict?: Verdict): Promise<void> {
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
