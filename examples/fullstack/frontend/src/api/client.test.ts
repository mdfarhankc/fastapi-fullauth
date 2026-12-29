import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { request, whenSignedOut } from "./client";
import { redact, traffic } from "./traffic";

type Reply = [status: number, body?: unknown, headers?: Record<string, string>];
let calls: string[];

function serve(replies: Record<string, Reply[]>) {
  calls = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    const key = `${init.method} ${url.replace("/api/v1", "")}`;
    calls.push(key);
    const queue = replies[key] ?? [];
    const [status, body, headers] = (queue.length > 1 ? queue.shift() : queue[0]) ?? [500];
    return new Response(body === undefined ? null : JSON.stringify(body), { status, headers });
  });
}

beforeEach(() => traffic.clear());
afterEach(() => vi.unstubAllGlobals());

test("an expired session is renewed and the call repeated", async () => {
  serve({ "GET /auth/me": [[401], [401], [200, { id: "1" }]], "POST /auth/refresh": [[200, {}]] });
  expect(await request("GET", "/auth/me")).toEqual({ id: "1" });
  expect(calls.filter((c) => c.includes("refresh"))).toHaveLength(1);
});

test("a session another tab already renewed is not refreshed twice", async () => {
  serve({ "GET /auth/me": [[401], [200, { id: "1" }]] });
  await request("GET", "/auth/me");
  expect(calls).toEqual(["GET /auth/me", "GET /auth/me"]);
});

test("a session that cannot be renewed signs the user out", async () => {
  const signedOut = vi.fn();
  whenSignedOut(signedOut);
  serve({ "GET /auth/me": [[401, { detail: "Nope" }]], "POST /auth/refresh": [[401]] });
  await expect(request("GET", "/auth/me")).rejects.toThrow("Nope");
  expect(signedOut).toHaveBeenCalledOnce();
});

test("wrong credentials do not trigger a refresh", async () => {
  serve({ "POST /auth/login": [[401, { detail: "Nope" }]] });
  await expect(request("POST", "/auth/login", { renew: false })).rejects.toThrow("Nope");
  expect(calls).toEqual(["POST /auth/login"]);
});

test("a stale CSRF cookie is replaced and the call repeated", async () => {
  serve({
    "POST /auth/logout": [[403, { detail: "CSRF cookie signature invalid." }], [204]],
    "GET /meta": [[200, {}]],
  });
  await request("POST", "/auth/logout");
  expect(calls).toEqual(["POST /auth/logout", "GET /meta", "POST /auth/logout"]);
});

test("a rate limit says how long to wait", async () => {
  serve({ "POST /x": [[429, { detail: "Too many" }, { "Retry-After": "42" }]] });
  await expect(request("POST", "/x")).rejects.toThrow("Try again in 42 seconds");
});

test("secrets never reach the request panel", async () => {
  serve({ "POST /auth/login": [[200, { access_token: "eyJ", user: { email: "a@b.c" } }]] });
  await request("POST", "/auth/login", { body: { email: "a@b.c", password: "hunter22" } });
  const shown = JSON.stringify(traffic.list());
  expect(shown).toContain("a@b.c");
  expect(shown).not.toMatch(/eyJ|hunter22/);
});

test("redaction covers nested values and keeps harmless ones", () => {
  expect(
    redact({ recovery_codes: ["a"], items: [{ mfa_token: "t" }], recovery_codes_remaining: 9 }),
  ).toEqual({
    recovery_codes: "(hidden)",
    items: [{ mfa_token: "(hidden)" }],
    recovery_codes_remaining: 9,
  });
});
