// The UI's preferences, kept in localStorage across reloads.

import { ruleDurations, type RuleDuration } from "./types";

// An on/off preference, stored as "true" or "false".
class StoredFlag {
  constructor(
    readonly key: string,
    private readonly fallback: boolean,
  ) {}

  get(): boolean {
    const stored = localStorage.getItem(this.key);
    return stored === null ? this.fallback : stored === "true";
  }

  set(on: boolean) {
    localStorage.setItem(this.key, String(on));
  }
}

// A preference that is one of a few names, stored as the name.
class StoredChoice<T extends string> {
  constructor(
    readonly key: string,
    private readonly choices: readonly T[],
    private readonly fallback: T,
  ) {}

  get(): T {
    const stored = localStorage.getItem(this.key);
    return this.choices.find((c) => c === stored) ?? this.fallback;
  }

  set(choice: T) {
    localStorage.setItem(this.key, choice);
  }
}

export type TimeFormat = "relative" | "absolute";

export const settings = {
  configRulesOpen: new StoredFlag("configRulesOpen", false),
  notificationsEnabled: new StoredFlag("notificationsEnabled", true),
  timeFormat: new StoredChoice<TimeFormat>(
    "timeFormat",
    ["relative", "absolute"],
    "relative",
  ),
  ruleDuration: new StoredChoice<RuleDuration>(
    "ruleDuration",
    ruleDurations,
    "2m",
  ),
};
