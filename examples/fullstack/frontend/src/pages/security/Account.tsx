import { LockKeyhole, Trash2 } from "lucide-react";

import { Form, NewPasswordField, TextField } from "@/components/form";
import { Section } from "@/components/page";
import { Checkbox } from "@/components/ui/checkbox";
import { Field, FieldLabel } from "@/components/ui/field";
import { usePresence } from "@/components/use-presence";
import { useAction } from "@/hooks/data";

import { api } from "../../api/auth";
import { useSession } from "../../session/SessionContext";

export function Password() {
  const { endSession } = useSession();
  const action = useAction();
  return (
    <Section
      icon={LockKeyhole}
      title="Password"
      description="Changing it signs out every device, including this one."
    >
      <Form
        action={action}
        submit="Change password"
        onSubmit={async (v) => {
          await api.changePassword(v.new_password ?? "", v.current_password || undefined);
          endSession("Password changed. Sign in with it.");
        }}
      >
        <TextField
          label="Current password"
          name="current_password"
          type="password"
          autoComplete="current-password"
          hint="Leave empty if this account has never had one."
        />
        <NewPasswordField label="New password" />
      </Form>
    </Section>
  );
}

export function DeleteAccount() {
  const { endSession } = useSession();
  const action = useAction();
  const { confirm, dialog } = usePresence();
  return (
    <Section
      icon={Trash2}
      title="Delete account"
      description="This removes your account and signs you out everywhere. It cannot be undone."
    >
      <Form
        action={action}
        submit="Delete my account"
        variant="destructive"
        onSubmit={async () => {
          await confirm(api.deleteAccount);
          endSession("Your account is deleted.");
        }}
      >
        <Field orientation="horizontal">
          <Checkbox id="permanent" required />
          <FieldLabel htmlFor="permanent">I understand this is permanent</FieldLabel>
        </Field>
      </Form>
      {dialog}
    </Section>
  );
}
