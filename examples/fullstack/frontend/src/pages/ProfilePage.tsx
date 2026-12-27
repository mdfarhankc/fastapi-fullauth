import { useEffect, useState } from "react";
import { toast } from "sonner";

import { Form, Notice, TextField } from "@/components/form";
import { PageHeader, Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useAction } from "@/hooks/data";

import { api } from "../api/auth";
import { useSession, useUser } from "../session/SessionContext";

export function ProfilePage() {
  const user = useUser();
  const { setUser } = useSession();
  const profile = useAction();
  const verification = useAction();
  const [sent, setSent] = useState(false);

  // An email link opened in another tab, or an admin, may have changed this account.
  useEffect(() => {
    let shown = true;
    const refresh = () =>
      api.me().then(
        (latest) => shown && setUser(latest),
        () => undefined, // Offline: keep showing what is already here.
      );
    void refresh();
    window.addEventListener("focus", refresh);
    return () => {
      shown = false;
      window.removeEventListener("focus", refresh);
    };
  }, []);
  const roles = user.is_superuser ? ["Superuser", ...user.roles] : user.roles;

  return (
    <>
      <PageHeader title={user.display_name || "Your profile"} />

      {!user.is_verified && (
        <div className="mb-5 space-y-3">
          <Notice kind="wait">
            {sent
              ? "A new link is on its way. Open it from your inbox."
              : "Your email is not verified yet. Open the link in your inbox."}
          </Notice>
          {verification.error && <Notice kind="error">{verification.error}</Notice>}
          <Button
            type="button"
            variant="outline"
            size="lg"
            disabled={verification.busy}
            onClick={() =>
              verification.run(async () => {
                await api.requestVerification();
                setSent(true);
              })
            }
          >
            Send another link
          </Button>
        </div>
      )}

      <Section title="Account">
        <dl className="grid grid-cols-[max-content_1fr] items-center gap-x-8 gap-y-3">
          <dt className="text-muted-foreground">Email</dt>
          <dd className="flex flex-wrap items-center gap-2 font-medium wrap-anywhere">
            <span>{user.email}</span>
            {user.is_verified && <Badge variant="secondary">Verified</Badge>}
          </dd>
          <dt className="text-muted-foreground">Roles</dt>
          <dd className="flex flex-wrap gap-1.5">
            {roles.length === 0 && "None"}
            {roles.map((role) => (
              <Badge key={role}>{role}</Badge>
            ))}
          </dd>
        </dl>
      </Section>

      <Section title="Name" description="Shown in the app and added to your access token.">
        <Form
          action={profile}
          submit="Save name"
          onSubmit={async (v) => {
            setUser(await api.updateProfile(v.display_name ?? ""));
            toast.success("Name saved");
          }}
        >
          <TextField
            label="Name"
            name="display_name"
            autoComplete="name"
            defaultValue={user.display_name}
            maxLength={100}
            required
          />
        </Form>
      </Section>
    </>
  );
}
