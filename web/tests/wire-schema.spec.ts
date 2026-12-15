import { expect, test } from "@playwright/test";
import { WSMessage } from "../src/lib/types";
import * as push from "./push-golden.ts";
import * as wire from "./wire-golden.ts";

for (const [name, schema, value] of [...wire.golden, ...push.golden]) {
  test(`the schema parses Go's ${name} unchanged`, () => {
    expect(schema.parse(value)).toEqual(value);
  });
}

test("a list Go encodes as null parses as empty", () => {
  const parsed = WSMessage.parse({
    ...wire.snapshot,
    requests: null,
    made_rules: null,
  });
  expect(parsed).toMatchObject({ requests: [], made_rules: [] });
});

test("a message of an unknown type fails", () => {
  expect(WSMessage.safeParse({ type: "newer_event" }).success).toBe(false);
});
