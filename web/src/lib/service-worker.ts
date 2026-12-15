import { z } from "zod";
import type { RequestID } from "./types.ts";

// The service worker's URL, with no hash. It sits at the root, so its scope
// covers every page of the web UI.
export const serviceWorkerURL = "/sw.js";

// How long after each push Firefox checks for a shown notification, in milliseconds (ADR 0025).
const firefoxCheckDelay = 3_000;

// How long an ended request's notification stays, in milliseconds, past Firefox's check.
export const endedShownFor = firefoxCheckDelay + 2_000;

// What a notification calls a request.
export const approvalRequest = "Approval request";

// The body that a request's notification shows once the request has ended.
export const endedBody = `${approvalRequest} ended`;

// Records when a notification was shown, since Firefox's Notification has no timestamp.
const ShownAt = z.object({ at: z.number() });
type ShownAt = z.infer<typeof ShownAt>;

// The notifications that a registration shows for requests.
export class RequestNotifications {
  readonly #registration: ServiceWorkerRegistration;

  constructor(registration: ServiceWorkerRegistration) {
    this.#registration = registration;
  }

  // Returns the ID of the request that the notification was shown for.
  static requestOf(n: Notification): RequestID {
    return n.tag;
  }

  // Shows the request's notification, replacing any notification already shown for the request.
  show(
    id: RequestID,
    title: string,
    options: Omit<NotificationOptions, "tag" | "data">,
  ): Promise<void> {
    const data: ShownAt = { at: Date.now() };
    return this.#registration.showNotification(title, {
      ...options,
      tag: id,
      data,
    });
  }

  // Returns the notifications shown for the request.
  shown(id: RequestID): Promise<Notification[]> {
    return this.#registration.getNotifications({ tag: id });
  }

  // Closes the request's notifications, each once Firefox's check of its push has passed (ADR 0025).
  async close(id: RequestID): Promise<void> {
    const shown = await this.shown(id);
    await Promise.all(shown.map(closeAfterCheck));
  }
}

async function closeAfterCheck(n: Notification): Promise<void> {
  const at = ShownAt.safeParse(n.data).data?.at ?? Date.now();
  const left = at + firefoxCheckDelay - Date.now();
  if (left > 0) await new Promise((done) => setTimeout(done, left));
  n.close();
}

// Returns the request notifications of this page's service worker, if it has one.
export async function pageNotifications(): Promise<
  RequestNotifications | undefined
> {
  const registration = await navigator.serviceWorker?.getRegistration();
  return registration && new RequestNotifications(registration);
}
