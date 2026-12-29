import { Fingerprint, KeyRound } from "lucide-react";
import { toast } from "sonner";

import { Notice } from "@/components/form";
import { Row, Rows, Section } from "@/components/page";
import { Button } from "@/components/ui/button";
import { usePresence } from "@/components/use-presence";
import { useAction, useData } from "@/hooks/data";
import { device, when } from "@/lib/format";

import { api } from "../../api/auth";
import { createPasskey } from "../../api/passkeys";

export function Passkeys() {
  const { data, error, reload } = useData(api.passkeys);
  const action = useAction();
  const { confirm, dialog } = usePresence();
  const problem = error ?? action.error;

  async function add() {
    await confirm((password) => createPasskey(device(navigator.userAgent), password));
    await reload();
    toast.success("Passkey added");
  }

  async function remove(id: string) {
    await api.deletePasskey(id);
    await reload();
    toast.success("Passkey removed");
  }

  return (
    <Section
      icon={Fingerprint}
      title="Passkeys"
      description="Sign in with your fingerprint, face or device PIN instead of a password."
    >
      <Rows>
        {data?.map((passkey) => (
          <Row
            key={passkey.id}
            icon={KeyRound}
            title={passkey.device_name}
            detail={`Added ${when(passkey.created_at)}, last used ${when(passkey.last_used_at)}`}
            action={
              <Button
                type="button"
                variant="outline"
                disabled={action.busy}
                onClick={() => action.run(() => remove(passkey.id))}
              >
                Remove
              </Button>
            }
          />
        ))}
      </Rows>
      {problem && <Notice kind="error">{problem}</Notice>}
      <Button type="button" size="lg" disabled={action.busy} onClick={() => action.run(add)}>
        Add a passkey
      </Button>
      {dialog}
    </Section>
  );
}
