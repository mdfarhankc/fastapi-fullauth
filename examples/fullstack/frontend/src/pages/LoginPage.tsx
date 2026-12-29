import { Fingerprint, Globe } from "lucide-react";
import { useState } from "react";
import { Link, useLocation } from "react-router";

import { CodeField } from "@/components/code-field";
import { Form, Notice, TextField } from "@/components/form";
import { AuthCard, UserAvatar } from "@/components/page";
import { Button } from "@/components/ui/button";
import { FieldSeparator } from "@/components/ui/field";
import { useAction, useData } from "@/hooks/data";
import { cn } from "@/lib/utils";

import { api } from "../api/auth";
import { ApiError } from "../api/client";
import { providerName, startSignIn } from "../api/oauth";
import { signInWithPasskey } from "../api/passkeys";
import type { Meta } from "../api/types";
import { useSession } from "../session/SessionContext";

/** Replaces the API's answer to wrong input with one that says what to do. */
async function explain401<T>(work: Promise<T>, message: string): Promise<T> {
  try {
    return await work;
  } catch (error) {
    throw error instanceof ApiError && error.status === 401 ? new Error(message) : error;
  }
}

export function LoginPage() {
  const { demo, farewell, setUser } = useSession();
  const state = useLocation().state as { notice?: string } | null;
  const notice = farewell?.notice ?? state?.notice;
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [email, setEmail] = useState("");
  const providers = useData(api.providers);
  const password = useAction();
  const other = useAction();

  async function signIn(email: string, secret: string) {
    const result = await explain401(
      api.login(email, secret),
      "That email and password do not match an account.",
    );
    if ("mfa_token" in result) setMfaToken(result.mfa_token);
    else setUser(result.user);
  }

  async function passkeySignIn() {
    const result = await explain401(
      signInWithPasskey(email.trim()),
      "This app does not know that passkey. It may belong to another project on this address, or to data that was deleted. Pick another, or sign in with your password and add a new one.",
    );
    setUser(result.user);
  }

  if (mfaToken) return <CodeStep token={mfaToken} onBack={() => setMfaToken(null)} />;

  return (
    <div className={cn("grid items-start gap-8", demo && "md:grid-cols-[1.15fr_1fr]")}>
      <AuthCard
        title="Sign in"
        footer={
          <>
            New here?{" "}
            <Link to="/register" className="font-medium text-primary underline underline-offset-4">
              Create account
            </Link>
          </>
        }
      >
        {notice && <Notice kind="ok">{notice}</Notice>}
        <Form
          action={password}
          submit="Sign in"
          wide
          onSubmit={(v) => signIn(v.email ?? "", v.password ?? "")}
        >
          <TextField
            label="Email"
            name="email"
            type="email"
            autoComplete="username"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
          />
          <TextField
            label="Password"
            name="password"
            type="password"
            autoComplete="current-password"
            required
          />
        </Form>
        <p className="text-center text-sm">
          <Link to="/forgot-password" className="text-primary underline underline-offset-4">
            Forgot your password?
          </Link>
        </p>
        <FieldSeparator className="mt-0 mb-4 *:data-[slot=field-separator-content]:bg-card">or</FieldSeparator>
        <div className="grid gap-2.5">
          <Button
            type="button"
            variant="outline"
            className="h-10"
            disabled={other.busy}
            onClick={() => other.run(passkeySignIn)}
          >
            <Fingerprint />
            Use a passkey
          </Button>
          {providers.data?.providers.map((name) => (
            <Button
              key={name}
              type="button"
              variant="outline"
              className="h-10"
              disabled={other.busy}
              onClick={() => other.run(() => startSignIn(name))}
            >
              <Globe />
              Continue with {providerName(name)}
            </Button>
          ))}
        </div>
        <p className="text-center text-sm text-muted-foreground">
          Several passkeys? Enter your email first to see only yours.
        </p>
        {other.error && <Notice kind="error">{other.error}</Notice>}
      </AuthCard>
      {demo && (
        <ReadyMade
          demo={demo}
          busy={password.busy}
          onPick={(email) => password.run(() => signIn(email, demo.password))}
        />
      )}
    </div>
  );
}

interface ReadyMadeProps {
  demo: NonNullable<Meta["demo"]>;
  busy: boolean;
  onPick: (email: string) => void;
}

function ReadyMade({ demo, busy, onPick }: ReadyMadeProps) {
  return (
    <section className="mx-auto w-full max-w-md md:pt-7">
      <h2 className="font-heading text-xl font-semibold">Ready-made accounts</h2>
      <p className="mt-1 mb-4 text-sm text-muted-foreground">
        One click signs you in. The password for all of them is{" "}
        <code className="font-mono whitespace-nowrap text-foreground">{demo.password}</code>.
      </p>
      <ul className="space-y-2.5">
        {demo.accounts.map((account) => (
          <li key={account.email}>
            <button
              type="button"
              disabled={busy}
              onClick={() => onPick(account.email)}
              className="flex w-full items-center gap-3 rounded-lg border bg-card p-3 text-left text-sm transition-colors outline-none hover:border-primary/50 hover:bg-accent focus-visible:ring-3 focus-visible:ring-ring/50 disabled:opacity-60"
            >
              <UserAvatar name={account.email.split("@")[0] ?? ""} />
              <span className="min-w-0">
                <span className="block truncate font-medium">{account.email}</span>
                <span className="block text-muted-foreground">{account.summary}</span>
              </span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

function CodeStep({ token, onBack }: { token: string; onBack: () => void }) {
  const { setUser } = useSession();
  const action = useAction();
  const [recovery, setRecovery] = useState(false);
  // A new key empties the boxes after a wrong code.
  const [attempt, setAttempt] = useState(0);

  async function verify(code: string) {
    try {
      const work = api.verifyCode(token, code.trim());
      const message = "That code did not work. Each one works once; wait for the next.";
      setUser((await explain401(work, message)).user);
    } catch (error) {
      setAttempt((n) => n + 1);
      throw error;
    }
  }

  return (
    <AuthCard
      title="Enter your code"
      description={
        recovery
          ? "Use one of the recovery codes you saved. Each works once."
          : "Open your authenticator app and type the 6 digits it shows."
      }
    >
      <Form action={action} submit="Verify code" wide onSubmit={(v) => verify(v.code ?? "")}>
        {recovery ? (
          <TextField label="Recovery code" name="code" autoComplete="off" autoFocus required />
        ) : (
          <CodeField key={attempt} label="Code" autoFocus />
        )}
      </Form>
      <div className="flex flex-wrap justify-between gap-2">
        <Button type="button" variant="link" className="px-0" onClick={() => setRecovery(!recovery)}>
          {recovery ? "Use the app instead" : "Lost your phone?"}
        </Button>
        <Button type="button" variant="link" className="px-0" onClick={onBack}>
          Use a different account
        </Button>
      </div>
    </AuthCard>
  );
}
