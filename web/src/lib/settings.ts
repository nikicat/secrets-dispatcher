// The UI's preferences, kept in localStorage across reloads.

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

// The durations a temporary rule can be made for, as Go duration strings.
export const ruleDurations = ["2m", "15m", "1h", "8h"] as const;
export type RuleDuration = (typeof ruleDurations)[number];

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
