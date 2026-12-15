import { expect, test } from "@playwright/test";
import { Choice, Decider, RequestRecord, WSMessage } from "../src/lib/types";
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

// A request whose type, requester type and choice ids a newer daemon adds.
const newerRequest = {
  id: "req-new",
  created_at: "2026-11-21T12:00:00Z",
  type: "new_type",
  requester: { type: "new_requester", name: "agent" },
  action: "Do something new",
  target: "Thing",
  description: "",
  data: { thing: "new" },
  choices: [{ id: "approve" }, { id: "new_choice" }],
};

test("a request of a newer daemon parses and keeps its names", () => {
  const parsed = WSMessage.parse({
    type: "request_created",
    request: { ...newerRequest, expires_at: "2026-11-21T12:05:00Z" },
  });
  expect(parsed).toEqual({
    type: "request_created",
    request: {
      ...newerRequest,
      type: "other",
      sent_type: "new_type",
      choices: [{ id: "approve" }, { id: "other", sent_id: "new_choice" }],
      expires_at: "2026-11-21T12:05:00Z",
    },
  });
});

test("a decider of a newer daemon parses and keeps its label", () => {
  const parsed = WSMessage.parse({
    type: "history_entry",
    history_entry: {
      request: newerRequest,
      resolution: "approved",
      resolved_at: "2026-11-21T12:00:00Z",
      by: { kind: "new_kind", label: "by something new" },
    },
  });
  expect(parsed).toMatchObject({
    history_entry: {
      by: { kind: "other", sent_kind: "new_kind", label: "by something new" },
    },
  });
});

test("a user on a surface of a newer daemon parses as another decider", () => {
  const by = { kind: "user", surface: "watch", label: "via watch" };
  expect(Decider.parse(by)).toEqual({
    kind: "other",
    sent_kind: "user",
    label: "via watch",
  });
});

test("a known name with a malformed variant fails", () => {
  expect(Choice.safeParse({ id: "add_rule" }).success).toBe(false);
  expect(Decider.safeParse({ kind: "rule", label: "rule" }).success).toBe(
    false,
  );
  const request = { ...newerRequest, type: "get_secret", data: {} };
  expect(RequestRecord.safeParse(request).success).toBe(false);
});
