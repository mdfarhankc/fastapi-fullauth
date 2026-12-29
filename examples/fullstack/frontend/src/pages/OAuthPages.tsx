import { Link, useNavigate, useParams, useSearchParams } from "react-router";

import { Form, Notice, TextField } from "@/components/form";
import { AuthCard } from "@/components/page";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field, FieldLabel } from "@/components/ui/field";
import { Spinner } from "@/components/ui/spinner";
import { useAction, useOnce } from "@/hooks/data";

import { api } from "../api/auth";
import { finish, providerName } from "../api/oauth";
import { useSession } from "../session/SessionContext";

export function OAuthCallbackPage() {
  const { provider = "" } = useParams();
  const [params] = useSearchParams();
  const { user, setUser } = useSession();
  const navigate = useNavigate();
  const action = useAction();

  useOnce(() => {
    void action.run(async () => {
      const result = await finish(provider, params);
      if (result.purpose === "sign-in") setUser(result.user);
      await navigate(result.purpose === "link" ? "/security" : "/profile", { replace: true });
    });
  });

  return (
    <AuthCard title={providerName(provider)}>
      {action.error ? (
        <>
          <Notice kind="error">{action.error}</Notice>
          <Button asChild className="h-10 w-full">
            <Link to={user ? "/security" : "/login"}>{user ? "Back to security" : "Back to sign in"}</Link>
          </Button>
        </>
      ) : (
        <p className="flex items-center gap-2 text-muted-foreground">
          <Spinner /> Finishing up
        </p>
      )}
    </AuthCard>
  );
}

/** Plays the part of Google's or GitHub's own sign-in page. */
export function DemoProviderPage() {
  const [params] = useSearchParams();
  const action = useAction();
  return (
    <AuthCard
      title="Demo provider"
      description="This page stands in for Google or GitHub, so you can be anyone. Try the address of an account that already exists, with and without a confirmed email, and see what the API answers."
    >
      <Form
        action={action}
        submit="Continue"
        wide
        onSubmit={async (v) => {
          const { redirect_to } = await api.approveDemo({
            email: v.email ?? "",
            email_verified: v.email_verified === "on",
            state: params.get("state") ?? "",
            redirect_uri: params.get("redirect_uri") ?? "",
          });
          location.assign(redirect_to);
        }}
      >
        <TextField label="Email at the provider" name="email" type="email" required />
        <Field orientation="horizontal">
          <Checkbox id="email-verified" name="email_verified" defaultChecked />
          <FieldLabel htmlFor="email-verified">The provider has confirmed this email</FieldLabel>
        </Field>
      </Form>
    </AuthCard>
  );
}
