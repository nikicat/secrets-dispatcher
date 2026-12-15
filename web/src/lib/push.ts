// Keeps this browser's Web Push subscription in step with its notifications
// setting. A phone suspends a page in the background, so only a push reaches
// it (ADR 0025).
import { deletePushSubscription, setPushSubscription } from "./api";
import { serviceWorkerURL } from "./service-worker";
import type { RequestID, VAPIDPublicKey } from "./types";

// This browser's push subscription, which follows the latest wanted VAPID key.
export class PushSubscriber {
  #wanted: VAPIDPublicKey | null = null;
  #turns: Promise<void> = Promise.resolve();
  #active = false;

  // True while this browser takes pushes. False otherwise, also after a failed
  // subscribe.
  get active(): boolean {
    return this.#active;
  }

  // Subscribes this browser under the given key, or ends its pushes when the
  // key is null. The last call wins, and a failure is logged.
  sync(key: VAPIDPublicKey | null): void {
    this.#wanted = key;
    this.#turns = this.#turns.then(() => this.#apply());
  }

  async #apply(): Promise<void> {
    const key = this.#wanted;
    if (!isSupported()) return;
    try {
      await (key === null ? unsubscribe() : subscribe(key));
      this.#active = key !== null;
    } catch (error) {
      this.#active = false;
      console.warn(
        `Syncing this browser's pushes to key ${key} failed:`,
        error,
      );
    }
  }
}

function isSupported(): boolean {
  return "serviceWorker" in navigator && "PushManager" in window;
}

async function subscribe(key: VAPIDPublicKey): Promise<void> {
  const registration = await navigator.serviceWorker.register(serviceWorkerURL);
  await navigator.serviceWorker.ready;
  let subscription = await registration.pushManager.getSubscription();
  if (subscription !== null && namedKey(subscription) !== key) {
    await subscription.unsubscribe();
    subscription = null;
  }
  subscription ??= await registration.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey: key,
  });
  await setPushSubscription(subscription.toJSON());
}

// Ends this browser's pushes, whichever page load subscribed it.
async function unsubscribe(): Promise<void> {
  const registration = await navigator.serviceWorker.getRegistration();
  const subscription = await registration?.pushManager.getSubscription();
  if (!subscription) return;
  await subscription.unsubscribe();
  await deletePushSubscription();
}

// The key a subscription names, spelled as the daemon spells it: unpadded
// base64url.
function namedKey(subscription: PushSubscription): VAPIDPublicKey | null {
  const key = subscription.options.applicationServerKey;
  if (key === null) return null;
  return btoa(String.fromCharCode(...new Uint8Array(key)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

// Closes the request's pushed notification. A request this session answers
// gets no ended push to close it (ADR 0025).
export async function closePushedNotification(id: RequestID): Promise<void> {
  if (!isSupported()) return;
  const registration =
    await navigator.serviceWorker.getRegistration(serviceWorkerURL);
  const shown = (await registration?.getNotifications({ tag: id })) ?? [];
  for (const n of shown) n.close();
}
