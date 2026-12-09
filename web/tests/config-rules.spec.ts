import { expect, type Page, test } from "@playwright/test";
import {
  autoApproveRuleOf,
  madeRule,
  startTestBackend,
  type TestBackend,
} from "./fixtures/test-utils.mts";
import type { WSSnapshotMessage } from "../src/lib/types.ts";

// These tests verify that the rules in the config display in the WebUI.

let backend: TestBackend;

/**
 * Opens the app logged in, with the given fields merged into its snapshot, and
 * expands the Config Rules section, which starts collapsed.
 */
async function openConfigRules(
  page: Page,
  fields: Partial<WSSnapshotMessage>,
): Promise<void> {
  await backend.openWith(page, {
    rewrite: (snapshot) => ({ ...snapshot, ...fields }),
  });
  await page.getByText("Config Rules").click();
}

test.beforeAll(async () => {
  backend = await startTestBackend();
});

test.afterAll(async () => {
  await backend.cleanup();
});

test.describe("Config Rules", () => {
  test("config rules from snapshot appear in main content", async ({
    page,
  }) => {
    await openConfigRules(page, {
      config_rules: [
        {
          name: "Allow GitHub CLI",
          action: "approve",
          operation: ["secret.search", "secret.read"],
          process: { name: "gh" },
          client: "laptop",
          params: { collection: ["default"] },
        },
      ],
    });

    await expect(page.getByText("Allow GitHub CLI")).toBeVisible();
    await expect(page.getByText("config", { exact: true })).toBeVisible();
    const props = page.locator(".rule-entry .props-table");
    await expect(
      props.getByRole("row", { name: "client laptop" }),
    ).toBeVisible();
    await expect(
      props.getByRole("row", { name: "collection default" }),
    ).toBeVisible();
  });

  test("each config rule shows its own action", async ({ page }) => {
    await openConfigRules(page, {
      config_rules: [
        {
          name: "Approve gh",
          action: "approve",
          client: "local",
          operation: ["secret.search"],
        },
        {
          name: "Ignore Chrome",
          action: "ignore",
          client: "local",
          operation: ["secret.write"],
        },
        {
          name: "Deny everyone",
          action: "deny",
          client: "*",
        },
      ],
    });

    const badge = (name: string) =>
      page.locator(".rule-entry", { hasText: name }).locator(".history-type");
    await expect(badge("Approve gh")).toHaveText("Approve secret.search");
    await expect(badge("Ignore Chrome")).toHaveText("Ignore secret.write");
    await expect(badge("Deny everyone")).toHaveText("Deny All");
    await expect(badge("Deny everyone")).toHaveClass(/rule-action--deny/);
  });

  test("two rules that share a name both show", async ({ page }) => {
    await openConfigRules(page, {
      config_rules: [
        { name: "kubelogin", action: "approve", client: "local" },
        { name: "kubelogin", action: "deny", client: "local" },
      ],
    });

    await expect(page.locator(".config-rules-section .rule-entry")).toHaveCount(
      2,
    );
  });

  test("config rules section hidden when no rules", async ({ page }) => {
    await backend.openWith(page, {
      rewrite: (s) => ({
        ...s,
        config_rules: [],
        made_rules: [],
        trusted_signers: [],
      }),
    });

    await expect(page.getByText("No pending requests")).toBeVisible();
    await expect(page.getByText("Config Rules")).not.toBeVisible();
  });

  test("config rules in main content coexist with made rules in sidebar", async ({
    page,
  }) => {
    await openConfigRules(page, {
      config_rules: [
        {
          name: "Config rule",
          action: "approve",
          client: "local",
          operation: ["secret.search"],
          process: { name: "gh" },
        },
      ],
      made_rules: [madeRule("temp-rule-1", autoApproveRuleOf("temp-invoker"))],
      trusted_signers: [],
    });
    await expect(page.getByText("Config rule", { exact: true })).toBeVisible();
    await expect(page.getByText("Config Rules (1)")).toBeVisible();

    await expect(page.getByText("Auto-Approve Rules")).toBeVisible();
    await expect(page.getByText("temp-invoker")).toBeVisible();
  });
});
