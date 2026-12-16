import { createStore, delMany, entries, get, set } from "idb-keyval";
import { z } from "zod";
import type {
  PendingRequest,
  RequestID,
  Subject,
  TargetName,
} from "./types.ts";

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

// Joins the target and the subject in a notification's body, as in a desktop notification's head (ADR 0024).
const headSeparator = " @ ";

// Returns the body of a pending request's notification, leaving out a part that is absent or empty.
export function requestHead(target?: TargetName, subject?: Subject): string {
  return [target, subject].filter((part) => part).join(headSeparator);
}

// Records when a notification was shown, since Firefox's Notification has no timestamp.
const ShownAt = z.object({ at: z.number() });
type ShownAt = z.infer<typeof ShownAt>;

// When an answered request expires, in milliseconds since the epoch.
const ExpiresAt = z.number();

// The requests answered in this browser's pages, each kept until it expires,
// since its created push lives as long (ADR 0025).
class AnsweredRequests {
  // createStore opens the database on first use, so the module can be
  // imported where there is no IndexedDB.
  readonly #store = createStore("answered-requests", "expires-at");

  // Returns whether a stored value is a record that has not expired, counting
  // a value that does not parse as expired.
  static #live(value: unknown, now: number): boolean {
    const at = ExpiresAt.safeParse(value).data;
    return at !== undefined && at > now;
  }

  // Records the request until it expires, and forgets the requests that have expired.
  async add(request: PendingRequest): Promise<void> {
    const now = Date.now();
    await set(request.id, request.expires_at.getTime(), this.#store);
    const expired = (await entries(this.#store))
      .filter(([, at]) => !AnsweredRequests.#live(at, now))
      .map(([id]) => id);
    await delMany(expired, this.#store);
  }

  async has(id: RequestID): Promise<boolean> {
    return AnsweredRequests.#live(await get(id, this.#store), Date.now());
  }
}

export const answeredRequests = new AnsweredRequests();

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

// Records that this page answered the request, so its created push shows
// nothing, and closes the request's notifications (ADR 0025).
export async function recordAnswer(request: PendingRequest): Promise<void> {
  await Promise.all([
    answeredRequests.add(request),
    pageNotifications().then((n) => n?.close(request.id)),
  ]);
}
