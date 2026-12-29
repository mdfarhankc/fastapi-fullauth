import { useState } from "react";
import { Link, useNavigate } from "react-router";

import { Form, NewPasswordField, Notice, TextField } from "@/components/form";
import { AuthCard } from "@/components/page";
import { Button } from "@/components/ui/button";
import { useAction, useFragmentToken, useOnce } from "@/hooks/data";

import { api } from "../api/auth";
import { ApiError } from "../api/client";
import { useSession } from "../session/SessionContext";

const EXPIRED = "This link has expired or was already used. Ask for a new one.";

function explainLink(error: unknown): never {
  if (error instanceof ApiError && error.status === 401) throw new Error(EXPIRED);
  throw error;
}

export function ForgotPasswordPage() {
  const action = useAction();
  const [sent, setSent] = useState(false);
  return (
    <AuthCard
      title="Reset your password"
      description="We'll email you a link to choose a new one."
      footer={
        <Link to="/login" className="font-medium text-primary underline underline-offset-4">
          Back to sign in
        </Link>
      }
    >
      {sent ? (
        <Notice kind="wait">
          If that address has an account, a link is on its way. It works for 15 minutes.
        </Notice>
      ) : (
        <Form
          action={action}
          submit="Send reset link"
          wide
          onSubmit={async (v) => {
            await api.requestReset(v.email ?? "");
            setSent(true);
          }}
        >
          <TextField label="Email" name="email" type="email" autoComplete="username" required />
        </Form>
      )}
    </AuthCard>
  );
}

export function ResetPasswordPage() {
  const token = useFragmentToken();
  const { endSession } = useSession();
  const navigate = useNavigate();
  const action = useAction();
  if (!token) return <BrokenLink retry="/forgot-password" />;
  return (
    <AuthCard title="Choose a new password" description="Every device will be signed out.">
      <Form
        action={action}
        submit="Save password"
        wide
        onSubmit={async (v) => {
          await api.confirmReset(token, v.new_password ?? "").catch(explainLink);
          endSession("Password saved. Sign in with it.");
          await navigate("/login");
        }}
      >
        <NewPasswordField label="New password" />
      </Form>
    </AuthCard>
  );
}

export function VerifyEmailPage() {
  const token = useFragmentToken();
  const { user, setUser } = useSession();
  const action = useAction();
  const [done, setDone] = useState(false);

  useOnce(() => {
    if (!token) return;
    void action.run(async () => {
      await api.confirmVerification(token).catch(explainLink);
      setDone(true);
      if (user) setUser(await api.me());
    });
  });

  if (!token) return <BrokenLink retry="/profile" />;
  return (
    <AuthCard title="Verify your email">
      {action.error && <Notice kind="error">{action.error}</Notice>}
      {done && <Notice kind="ok">Your email address is verified.</Notice>}
      <Button asChild className="h-10 w-full">
        <Link to="/profile">Go to your profile</Link>
      </Button>
    </AuthCard>
  );
}

function BrokenLink({ retry }: { retry: string }) {
  return (
    <AuthCard title="This link is incomplete" description="Open it from the email again.">
      <Button asChild className="h-10 w-full">
        <Link to={retry}>Ask for a new one</Link>
      </Button>
    </AuthCard>
  );
}
