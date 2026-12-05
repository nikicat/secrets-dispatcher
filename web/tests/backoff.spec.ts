import { expect, test } from "@playwright/test";
import { Backoff } from "../src/lib/backoff";

test("backoff doubles up to its max and starts over on reset", () => {
  const backoff = new Backoff(1000, 5000);
  expect([
    backoff.next(),
    backoff.next(),
    backoff.next(),
    backoff.next(),
  ]).toEqual([1000, 2000, 4000, 5000]);
  backoff.reset();
  expect(backoff.next()).toBe(1000);
});
