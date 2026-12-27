import { Globe, Link2 } from "lucide-react";
import { toast } from "sonner";

import { Notice } from "@/components/form";
import { Row, Rows, Section } from "@/components/page";
import { Button } from "@/components/ui/button";
import { usePresence } from "@/components/use-presence";
import { useAction, useData } from "@/hooks/data";

import { api } from "../../api/auth";
import { providerName, startLink } from "../../api/oauth";

export function Providers() {
  const available = useData(api.providers);
  const linked = useData(api.linkedAccounts);
  const action = useAction();
  const { confirm, dialog } = usePresence();
  const problem = available.error ?? linked.error ?? action.error;

  async function unlink(name: string) {
    await api.unlink(name);
    await linked.reload();
    toast.success(`${providerName(name)} unlinked`);
  }

  return (
    <Section
      icon={Link2}
      title="Linked accounts"
      description="Link a provider to sign in with it later. Its email does not have to match yours."
    >
      <Rows>
        {available.data?.providers.map((name) => {
          const account = linked.data?.find((a) => a.provider === name);
          return (
            <Row
              key={name}
              icon={Globe}
              title={providerName(name)}
              detail={account ? account.provider_email : "Not linked"}
              action={
                <Button
                  type="button"
                  variant="outline"
                  disabled={action.busy || !linked.data}
                  onClick={() =>
                    action.run(() =>
                      account ? unlink(name) : confirm((password) => startLink(name, password)),
                    )
                  }
                >
                  {account ? "Unlink" : "Link"}
                </Button>
              }
            />
          );
        })}
      </Rows>
      {problem && <Notice kind="error">{problem}</Notice>}
      {dialog}
    </Section>
  );
}
