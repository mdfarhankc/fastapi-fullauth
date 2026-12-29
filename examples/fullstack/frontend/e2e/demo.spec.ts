import { expect, test } from "@playwright/test";

import { PASSWORD, address, confirmPresence, register, signIn, signOut, totp } from "./helpers";

test("sign up, verify the email, then reset the password", async ({ page }) => {
  await register(page, address("signup"));
  await expect(page.getByText("Your email is not verified yet")).toBeVisible();

  await page.getByRole("link", { name: "Inbox" }).click();
  await page.getByRole("link", { name: "Open the link" }).first().click();
  await expect(page.getByText("Your email address is verified.")).toBeVisible();
  // The token must not stay behind in the address bar.
  expect(page.url()).not.toContain("token");
  await page.getByRole("link", { name: "Go to your profile" }).click();
  await expect(page.getByText("not verified")).toBeHidden();
  await signOut(page);

  await page.getByRole("link", { name: "Forgot your password?" }).click();
  // The sign-in page has an "Email" box too, so wait until it is gone.
  await expect(page.getByRole("heading", { name: "Reset your password" })).toBeVisible();
  await page.getByLabel("Email").fill(address("signup"));
  await page.getByRole("button", { name: "Send reset link" }).click();
  await expect(page.getByText("a link is on its way")).toBeVisible();
  await page.getByRole("link", { name: "Inbox" }).click();
  await page.getByRole("link", { name: "Open the link" }).first().click();
  await page.getByLabel("New password").fill("another-password");
  await page.getByRole("button", { name: "Save password" }).click();
  await expect(page.getByText("Password saved.")).toBeVisible();
  await signIn(page, address("signup"), "another-password");
  await expect(page.getByRole("heading", { name: "Test person" })).toBeVisible();
});

test("two-factor: set up, sign in with a code, turn off", async ({ page }) => {
  await register(page, address("mfa"));
  await page.getByRole("link", { name: "Security" }).click();
  await page.getByRole("button", { name: "Set up two-factor" }).click();
  await confirmPresence(page);
  const secret = await page.locator("code.key").innerText();
  await page.getByLabel("Code from the app").fill(totp(secret));
  await expect(page.getByRole("list", { name: "Recovery codes" }).getByRole("listitem")).toHaveCount(10);
  await page.getByRole("button", { name: "I saved them" }).click();
  await signOut(page);

  await signIn(page, address("mfa"));
  await expect(page.getByRole("heading", { name: "Enter your code" })).toBeVisible();
  await page.getByLabel("Code").fill("000000");
  await expect(page.getByRole("alert")).toContainText("That code did not work");
  // The code used to confirm is spent; the next one is already accepted.
  await page.getByLabel("Code").fill(totp(secret, 1));

  await page.getByRole("link", { name: "Security" }).click();
  await page.getByRole("button", { name: "Turn off" }).click();
  await confirmPresence(page);
  await expect(page.getByRole("button", { name: "Set up two-factor" })).toBeVisible();
});

test("passkey: add one, then sign in with it", async ({ page }) => {
  const devtools = await page.context().newCDPSession(page);
  await devtools.send("WebAuthn.enable");
  await devtools.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  await register(page, address("passkey"));
  await page.getByRole("link", { name: "Security" }).click();
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await confirmPresence(page);
  await expect(page.getByText("last used never")).toBeVisible();
  await signOut(page);

  await page.getByRole("button", { name: "Use a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Test person" })).toBeVisible();
});

test("a wrong password keeps the confirmation open", async ({ page }) => {
  await register(page, address("presence"));
  await page.getByRole("link", { name: "Security" }).click();
  await page.getByRole("button", { name: "Set up two-factor" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Current password").fill("wrong");
  await dialog.getByRole("button", { name: "Confirm" }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("provider: link it, sign in with it, unlink it", async ({ page }) => {
  await register(page, address("linker"));
  await page.getByRole("link", { name: "Security" }).click();
  await page.getByRole("button", { name: "Link", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Current password").fill(PASSWORD);
  await dialog.getByRole("button", { name: "Confirm" }).click();
  await page.getByLabel("Email at the provider").fill(address("work"));
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("main").getByText(address("work"))).toBeVisible();
  await signOut(page);

  await page.getByRole("button", { name: "Continue with Demo provider" }).click();
  await page.getByLabel("Email at the provider").fill(address("work"));
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("main").getByText(address("linker"))).toBeVisible();
  await page.getByRole("link", { name: "Security" }).click();
  await page.getByRole("button", { name: "Unlink" }).click();
  await expect(page.getByText("Not linked")).toBeVisible();
});

test("an admin grants a role and the user's access changes", async ({ page, browser }) => {
  await register(page, address("worker"));
  await page.getByRole("link", { name: "Access" }).click();
  await expect(page.getByText("Allowed", { exact: true })).toHaveCount(1);

  const admin = await (await browser.newContext()).newPage();
  await admin.goto("/login");
  await admin.getByRole("button", { name: "admin@example.com" }).click();
  await admin.getByRole("link", { name: "Admin" }).click();
  await admin.getByLabel(`Add a role to ${address("worker")}`).fill("editor");
  const row = admin.getByTestId(address("worker"));
  await row.getByRole("button", { name: "Add" }).click();
  await expect(row.getByRole("button", { name: "Remove role editor" })).toBeVisible();

  await page.getByRole("button", { name: "Check again" }).click();
  await expect(page.getByText("Allowed", { exact: true })).toHaveCount(3);

  await row.getByRole("button", { name: "Disable" }).click();
  await expect(row.getByRole("button", { name: "Enable" })).toBeVisible();
  await page.getByRole("button", { name: "Check again" }).click();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
});

test("sign out another device, then delete the account", async ({ page, browser }) => {
  await register(page, address("devices"));
  const other = await (await browser.newContext()).newPage();
  await signIn(other, address("devices"));
  await expect(other.getByRole("heading", { name: "Test person" })).toBeVisible();

  await page.getByRole("link", { name: "Security" }).click();
  await page.getByRole("main").getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("button", { name: "Sign out other devices" })).toBeHidden();
  await other.reload();
  await expect(other.getByRole("heading", { name: "Sign in" })).toBeVisible();

  await page.getByLabel("I understand this is permanent").check();
  await page.getByRole("button", { name: "Delete my account" }).click();
  await confirmPresence(page);
  await expect(page.getByText("Your account is deleted.")).toBeVisible();
  await signIn(page, address("devices"));
  await expect(page.getByRole("alert")).toContainText("do not match an account");
});

test("changing the password signs this device out", async ({ page }) => {
  await register(page, address("changer"));
  await page.getByRole("link", { name: "Security" }).click();
  await page.getByLabel("Current password").fill(PASSWORD);
  await page.getByLabel("New password").fill("another-password");
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(page.getByText("Password changed.")).toBeVisible();
  await signIn(page, address("changer"), "another-password");
  await expect(page.getByRole("heading", { name: "Test person" })).toBeVisible();
});

test("the request panel hides passwords and tokens", async ({ page }) => {
  await signIn(page, "user@example.com");
  await expect(page.getByRole("heading", { name: "Uma User" })).toBeVisible();
  const panel = page.getByRole("complementary", { name: "API requests" });
  await panel.getByText("POST /auth/login").click();
  await expect(panel.getByText("(hidden)").first()).toBeVisible();
  await expect(panel).not.toContainText(PASSWORD);
  await expect(panel).not.toContainText("eyJ");
});
