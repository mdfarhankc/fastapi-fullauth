import { MonitorSmartphone } from "lucide-react";
import { toast } from "sonner";

import { Notice } from "@/components/form";
import { Row, Rows, Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useAction, useData } from "@/hooks/data";
import { device, when } from "@/lib/format";

import { api } from "../../api/auth";

export function Sessions() {
  const { data, error, reload } = useData(api.sessions);
  const action = useAction();
  const change = (work: () => Promise<unknown>, done: string) =>
    action.run(async () => {
      await work();
      await reload();
      toast.success(done);
    });
  const problem = error ?? action.error;
  const others = data?.filter((s) => !s.current).length ?? 0;

  return (
    <Section
      icon={MonitorSmartphone}
      title="Where you're signed in"
      description="Sign out any device you don't recognise."
    >
      <Rows>
        {data?.map((session) => (
          <Row
            key={session.family_id}
            title={device(session.user_agent)}
            detail={`${session.ip_address ?? "Unknown address"}, last used ${when(session.last_used_at)}`}
            action={
              session.current ? (
                <Badge variant="secondary">This device</Badge>
              ) : (
                <Button
                  type="button"
                  variant="outline"
                  disabled={action.busy}
                  onClick={() => change(() => api.endSession(session.family_id), "Device signed out")}
                >
                  Sign out
                </Button>
              )
            }
          />
        ))}
      </Rows>
      {problem && <Notice kind="error">{problem}</Notice>}
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" size="lg" onClick={() => void reload()}>
          Refresh list
        </Button>
        {others > 0 && (
          <Button
            type="button"
            variant="outline"
            size="lg"
            disabled={action.busy}
            onClick={() => change(api.endOtherSessions, "Other devices signed out")}
          >
            Sign out other devices
          </Button>
        )}
      </div>
    </Section>
  );
}
