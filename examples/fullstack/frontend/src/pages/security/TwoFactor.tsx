import { Smartphone } from "lucide-react";
import { QRCodeSVG } from "qrcode.react";
import { useState } from "react";
import { toast } from "sonner";

import { CodeField } from "@/components/code-field";
import { CopyButton } from "@/components/copy-button";
import { Form, Notice } from "@/components/form";
import { Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { usePresence } from "@/components/use-presence";
import { useAction, useData } from "@/hooks/data";

import { api } from "../../api/auth";

export function TwoFactor() {
  const status = useData(api.mfaStatus);
  const [setup, setSetup] = useState<{ secret: string; provisioning_uri: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const action = useAction();
  const { confirm, dialog } = usePresence();
  const enabled = status.data?.enabled;

  async function finish(code: string) {
    setCodes((await api.mfaConfirm(code)).recovery_codes);
    setSetup(null);
    await status.reload();
  }

  async function turnOff() {
    await confirm(api.mfaDisable);
    setCodes(null);
    await status.reload();
    toast.success("Two-factor is off");
  }

  return (
    <Section
      icon={Smartphone}
      title="Two-factor sign-in"
      description="Ask for a code from your phone after the password."
      action={status.data && <Badge variant={enabled ? "default" : "outline"}>{enabled ? "On" : "Off"}</Badge>}
    >
      {codes && <RecoveryCodes codes={codes} onSaved={() => setCodes(null)} />}

      {setup && (
        <div className="grid gap-6 sm:grid-cols-[auto_1fr]">
          <QRCodeSVG
            className="rounded-lg border"
            value={setup.provisioning_uri}
            size={176}
            marginSize={2}
            title="Code to scan with your authenticator app"
          />
          <div className="space-y-5">
            <p>
              Scan this with an authenticator app such as Google Authenticator, or type in the key:{" "}
              <code className="key font-mono wrap-anywhere">{setup.secret}</code>
            </p>
            <Form action={action} submit="Turn on" onSubmit={(v) => finish(v.code ?? "")}>
              <CodeField label="Code from the app" />
            </Form>
            <Button type="button" variant="ghost" onClick={() => setSetup(null)}>
              Cancel
            </Button>
          </div>
        </div>
      )}

      {!setup && status.data && (
        <>
          {enabled && (
            <p className="text-muted-foreground">
              {status.data.recovery_codes_remaining} recovery codes left.
            </p>
          )}
          {action.error && <Notice kind="error">{action.error}</Notice>}
          {enabled ? (
            <Button
              type="button"
              variant="destructive"
              size="lg"
              disabled={action.busy}
              onClick={() => action.run(turnOff)}
            >
              Turn off
            </Button>
          ) : (
            <Button
              type="button"
              size="lg"
              disabled={action.busy}
              onClick={() => action.run(async () => setSetup(await confirm(api.mfaEnroll)))}
            >
              Set up two-factor
            </Button>
          )}
        </>
      )}
      {status.error && <Notice kind="error">{status.error}</Notice>}
      {dialog}
    </Section>
  );
}

function RecoveryCodes({ codes, onSaved }: { codes: string[]; onSaved: () => void }) {
  return (
    <div className="space-y-4">
      <Notice kind="wait">
        Save these recovery codes now. Each one signs you in once if you lose your phone, and they
        will not be shown again.
      </Notice>
      <ul
        aria-label="Recovery codes"
        className="grid grid-cols-2 gap-x-6 gap-y-2 rounded-lg bg-muted p-4 font-mono"
      >
        {codes.map((code) => (
          <li key={code}>{code}</li>
        ))}
      </ul>
      <div className="flex flex-wrap gap-2">
        <CopyButton text={codes.join("\n")} label="Copy codes" />
        <Button type="button" onClick={onSaved}>
          I saved them
        </Button>
      </div>
    </div>
  );
}
