import { request } from "./client";
import type { User } from "./types";

type Options<T> = T & { challenge_key: string };

function requireBrowserSupport() {
  if (!window.PublicKeyCredential?.parseCreationOptionsFromJSON) {
    throw new Error("This browser does not support passkeys. Try an up-to-date one.");
  }
}

/** The browser reports "cancelled", "timed out" and "no passkey" the same way. */
async function ask<T>(prompt: Promise<T | null>): Promise<T> {
  try {
    const credential = await prompt;
    if (credential) return credential;
  } catch (error) {
    if (error instanceof DOMException && error.name === "InvalidStateError") {
      throw new Error("This device already has a passkey for your account.");
    }
    if (!(error instanceof DOMException)) throw error;
  }
  throw new Error("No passkey was used. The prompt was closed or timed out.");
}

export async function createPasskey(device_name: string, password?: string): Promise<void> {
  requireBrowserSupport();
  const { challenge_key, ...options } = await request<
    Options<PublicKeyCredentialCreationOptionsJSON>
  >("POST", "/auth/passkeys/register/begin", {
    body: password ? { current_password: password } : undefined,
  });
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
  const credential = await ask(navigator.credentials.create({ publicKey }));
  await request("POST", "/auth/passkeys/register/complete", {
    body: {
      challenge_key,
      device_name,
      credential: (credential as PublicKeyCredential).toJSON(),
    },
  });
}

/** With an email, the browser offers only that account's passkeys. Without one it
 * offers every passkey saved for this host name, including other projects' on localhost. */
export async function signInWithPasskey(email?: string): Promise<{ user: User }> {
  requireBrowserSupport();
  const { challenge_key, ...options } = await request<
    Options<PublicKeyCredentialRequestOptionsJSON>
  >("POST", "/auth/passkeys/authenticate/begin", {
    renew: false,
    body: email ? { email } : undefined,
  });
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
  const credential = await ask(navigator.credentials.get({ publicKey }));
  return request("POST", "/auth/passkeys/authenticate/complete", {
    renew: false,
    body: { challenge_key, credential: (credential as PublicKeyCredential).toJSON() },
  });
}
