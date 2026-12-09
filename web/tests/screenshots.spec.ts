import { expect, test } from "@playwright/test";
import {
  historyEntry,
  pendingRequest,
  PROJECT_ROOT,
  secretItem,
  startTestBackend,
  type SecretRequestType,
  secretKind,
  type TestBackend,
} from "./fixtures/test-utils.mts";
import type {
  HistoryEntry,
  Decider,
  Resolution,
  ConfigRule,
  WSRequestCreatedMessage,
} from "../src/lib/types.ts";
import { join } from "node:path";
import { mkdir } from "node:fs/promises";

// Screenshot generation test.
// Run: make screenshots
// Output: docs/screenshots/

const SCREENSHOT_DIR = join(PROJECT_ROOT, "docs", "screenshots");

let backend: TestBackend;

test.beforeAll(async () => {
  backend = await startTestBackend();
  await mkdir(SCREENSHOT_DIR, { recursive: true });
});

test.afterAll(async () => {
  await backend.cleanup();
});

// -- Fixture data --

const now = new Date().toISOString();

/** A pending secret access request from an AI agent with process chain. */
const secretRequest: WSRequestCreatedMessage = {
  type: "request_created",
  request: pendingRequest({
    id: "req-screenshot-secret-001",
    ...secretKind("get_secret", {
      path: "/org/freedesktop/secrets/collection/login/github-token",
      label: "GitHub Personal Access Token",
      attributes: {
        "xdg:schema": "org.freedesktop.Secret.Generic",
        service: "github.com",
        username: "developer",
      },
    }),
    summary: "GitHub Personal Access Token",
    requester: {
      sender: ":1.142",
      invoker: { name: "app-org.freedesktop.secrets.slice", pid: 48210 },
      process_chain: [
        {
          name: "secret-tool",
          pid: 48210,
          exe: "/usr/bin/secret-tool",
          args: ["secret-tool", "lookup", "service", "github.com"],
          cwd: "/home/dev/src/my-project",
        },
        {
          name: "node",
          pid: 48200,
          exe: "/usr/bin/node",
          args: ["node", "/home/dev/.local/lib/claude-code/main.js"],
          cwd: "/home/dev/src/my-project",
        },
        {
          name: "claude",
          pid: 48100,
          exe: "/usr/local/bin/claude",
          args: ["claude"],
          cwd: "/home/dev/src/my-project",
        },
      ],
    },
  }),
};

/** A pending GPG commit signing request. */
const gpgSignRequest: WSRequestCreatedMessage = {
  type: "request_created",
  request: pendingRequest({
    id: "req-screenshot-gpg-001",
    type: "gpg_sign",
    summary: "my-project: feat: add OAuth2 login flow",
    requester: {
      sender: "local",
      connection_pid: 49300,
      invoker: undefined,
      process_chain: [
        {
          name: "secrets-dispatcher-gpg",
          pid: 49300,
          exe: "/home/dev/.local/bin/secrets-dispatcher-gpg",
          args: [
            "secrets-dispatcher-gpg",
            "--status-fd=2",
            "-bsau",
            "A1B2C3D4",
          ],
          cwd: "/home/dev/src/my-project",
        },
        {
          name: "git",
          pid: 49290,
          exe: "/usr/bin/git",
          args: ["git", "commit", "-S", "-m", "feat: add OAuth2 login flow"],
          cwd: "/home/dev/src/my-project",
        },
      ],
    },
    data: {
      repo_name: "my-project",
      kind: "commit",
      commit_msg:
        "feat: add OAuth2 login flow\n\nImplement authorization code grant with PKCE.\nAdd refresh token rotation and session management.",
      author: "Alice Developer <alice@example.com> 1741500000 +0100",
      committer: "Alice Developer <alice@example.com> 1741500000 +0100",
      key_id: "A1B2C3D4",
      changed_files: [
        "internal/auth/oauth2.go",
        "internal/auth/oauth2_test.go",
        "internal/auth/session.go",
        "internal/config/config.go",
        "go.mod",
        "go.sum",
      ],
      parent_hash: "f7ca80c",
      commit_object: "",
    },
  }),
};

/** History entries showing a mix of resolutions. */
function makeHistory(): HistoryEntry[] {
  const entries: HistoryEntry[] = [];
  const resolutions: {
    id: string;
    resolution: Resolution;
    by?: Decider;
    label: string;
    unit: string;
    collection: string;
    type: SecretRequestType;
  }[] = [
    {
      id: "hist-1",
      resolution: "approved",
      label: "Database Password (production)",
      unit: "deploy.service",
      collection: "deploy",
      type: "get_secret",
    },
    {
      id: "hist-2",
      resolution: "approved",
      by: { kind: "rule", rule: "Firefox", label: "rule Firefox" },
      label: "GitHub Token",
      unit: "firefox.desktop",
      collection: "login",
      type: "get_secret",
    },
    {
      id: "hist-3",
      resolution: "approved",
      by: { kind: "rule", rule: "Firefox", label: "rule Firefox" },
      label: "GitHub Token",
      unit: "firefox.desktop",
      collection: "login",
      type: "get_secret",
    },
    {
      id: "hist-4",
      resolution: "approved",
      by: { kind: "rule", rule: "Firefox", label: "rule Firefox" },
      label: "GitHub Token",
      unit: "firefox.desktop",
      collection: "login",
      type: "get_secret",
    },
    {
      id: "hist-5",
      resolution: "denied",
      label: "AWS Secret Key",
      unit: "unknown-script.service",
      collection: "cloud",
      type: "get_secret",
    },
    {
      id: "hist-6",
      resolution: "ignored",
      label: "Chrome Safe Storage",
      unit: "chrome.desktop",
      collection: "default",
      type: "write",
    },
  ];

  for (const r of resolutions) {
    entries.push({
      ...historyEntry(
        r.resolution,
        {
          id: r.id,
          ...secretKind(r.type, secretItem(r.collection, r.label)),
          summary: r.label,
          requester: {
            invoker: { name: r.unit, pid: 10000 },
          },
        },
        r.by,
      ),
      resolved_at: now,
    });
  }
  return entries;
}

const configRules: ConfigRule[] = [
  {
    name: "Firefox",
    action: "approve",
    operation: ["secret.read"],
    process: { exe: "/usr/lib/firefox/firefox" },
    client: "local",
  },
  {
    name: "Chrome probe",
    action: "ignore",
    operation: ["secret.write"],
    process: { exe: "*chrome*" },
    client: "local",
  },
  {
    name: "Deploy scripts",
    action: "approve",
    operation: ["secret.read"],
    process: { exe: "/usr/bin/ansible-playbook" },
    client: "local",
    params: { collection: ["deploy"] },
  },
];

// -- Screenshot tests --

test.describe("Screenshots", () => {
  test("webui-overview: pending requests with history and config rules", async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1280, height: 900 });

    // Intercept WebSocket to inject rich state.
    await backend.openWith(page, {
      rewrite: (snapshot) => ({
        ...snapshot,
        history: makeHistory(),
        config_rules: configRules,
      }),
      after: [secretRequest, gpgSignRequest],
    });

    await expect(page.locator(".card")).toHaveCount(2);
    await expect(page.getByText("Recent Activity")).toBeVisible();

    // Expand the commit body for a richer screenshot.
    await page.locator(".card--gpg_sign .commit-body-toggle summary").click();

    await page.screenshot({
      path: join(SCREENSHOT_DIR, "webui-overview.png"),
      fullPage: false,
      animations: "disabled",
    });
  });
});
