import { createStore, delMany, entries, get, set } from "idb-keyval";
import { z } from "zod";
import type { PendingRequest, RequestID } from "./types.ts";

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

// The IndexedDB database, and its store, of the requests answered in this browser's pages.
const answeredDatabase = "answered-requests";
const answeredStore = "expires-at";

// When an answered request expires, in milliseconds since the epoch.
const ExpiresAt = z.number();

// The requests answered in this browser's pages, each kept until it expires,
// since its created push lives as long (ADR 0025).
class AnsweredRequests {
  // createStore opens the database on first use, so the module imports where there is no IndexedDB.
  readonly #store = createStore(answeredDatabase, answeredStore);

  // Records the request until it expires, and forgets the requests that have expired.
  async add(request: PendingRequest): Promise<void> {
    const now = Date.now();
    await set(request.id, Date.parse(request.expires_at), this.#store);
    const expired = (await entries(this.#store))
      .filter(([, at]) => (ExpiresAt.safeParse(at).data ?? now) <= now)
      .map(([id]) => id);
    await delMany(expired, this.#store);
  }

  has(id: RequestID): Promise<boolean> {
    return get(id, this.#store).then((at) => at !== undefined);
  }
}

// The notifications that a registration shows for requests.
export class RequestNotifications {
  readonly #registration: ServiceWorkerRegistration;
  readonly #answered = new AnsweredRequests();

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

  // Records that a page answered the request, so its created push shows nothing, and closes its notifications (ADR 0025).
  async recordAnswer(request: PendingRequest): Promise<void> {
    await Promise.all([this.#answered.add(request), this.close(request.id)]);
  }

  // Returns whether a page of this browser answered the request.
  answered(id: RequestID): Promise<boolean> {
    return this.#answered.has(id);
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
