import { expect, test } from "@playwright/test";
import type { z } from "zod";
import {
  Choice,
  Decider,
  RequestRecord,
  Timestamp,
  WSMessage,
} from "../src/lib/types";
import * as push from "./push-golden.ts";
import * as wire from "./wire-golden.ts";

// Returns the value with each string that Timestamp parses as its Date.
function withDates(value: unknown): unknown {
  return JSON.parse(
    JSON.stringify(value),
    (_, field: unknown) => Timestamp.safeParse(field).data ?? field,
  );
}

for (const [name, schema, value] of [...wire.golden, ...push.golden]) {
  test(`the schema parses Go's ${name} unchanged but for its dates`, () => {
    expect(schema.parse(value)).toEqual(withDates(value));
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
      created_at: new Date(newerRequest.created_at),
      type: "other",
      sent: "new_type",
      choices: [{ id: "approve" }, { id: "other", sent: "new_choice" }],
      expires_at: new Date("2026-11-21T12:05:00Z"),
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
      by: { kind: "other", sent: "new_kind", label: "by something new" },
    },
  });
});

test("a user on a surface of a newer daemon parses as another decider", () => {
  const by = { kind: "user", surface: "watch", label: "via watch" };
  expect(Decider.parse(by)).toEqual({
    kind: "other",
    sent: "user",
    label: "via watch",
  });
});

// Returns the paths of the issues that the schema reports for the value.
function issuePaths(schema: z.ZodType, value: unknown): PropertyKey[][] {
  return schema.safeParse(value).error?.issues.map(({ path }) => path) ?? [];
}

test("a known name with a malformed variant fails at the missing field", () => {
  expect(issuePaths(Choice, { id: "add_rule" })).toEqual([["rule"]]);
  expect(issuePaths(Decider, { kind: "rule", label: "rule" })).toEqual([
    ["rule"],
  ]);
  const request = { ...newerRequest, type: "get_secret", data: {} };
  expect(issuePaths(RequestRecord, request)).toEqual([["data", "objects"]]);
  const entry = {
    type: "history_entry",
    history_entry: {
      request: newerRequest,
      resolution: "approved",
      resolved_at: "2026-11-21T12:00:00Z",
      by: { kind: "rule", label: "x" },
    },
  };
  expect(issuePaths(WSMessage, entry)).toEqual([
    ["history_entry", "by", "rule"],
  ]);
});
