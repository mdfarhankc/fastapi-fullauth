import { ChevronRight } from "lucide-react";
import { useSyncExternalStore } from "react";

import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

import { traffic, type Traffic } from "../api/traffic";

function statusTone(status: number) {
  if (status >= 400) return "bg-destructive/12 text-destructive";
  // 202 from sign-in means a second step is waiting.
  if (status === 202) return "bg-waiting/25 text-foreground";
  return "bg-success/14 text-success";
}

export function TrafficPanel({ className }: { className?: string }) {
  const entries = useSyncExternalStore(traffic.subscribe, traffic.list);
  return (
    <aside
      aria-label="API requests"
      className={cn("flex min-h-0 flex-col bg-card text-card-foreground", className)}
    >
      <header className="flex items-start justify-between gap-4 border-b p-5">
        <div>
          <h2 className="font-heading text-lg font-semibold">API requests</h2>
          <p className="text-sm text-muted-foreground">Newest first. Passwords and tokens are hidden.</p>
        </div>
        {entries.length > 0 && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={traffic.clear}
          >
            Clear
          </Button>
        )}
      </header>
      {entries.length === 0 ? (
        <p className="p-5 text-sm text-muted-foreground">
          Do something on the page to see its request here.
        </p>
      ) : (
        <ol className="flex-1 divide-y overflow-y-auto">
          {entries.map((entry) => (
            <Entry key={entry.id} entry={entry} />
          ))}
        </ol>
      )}
    </aside>
  );
}

function Entry({ entry }: { entry: Traffic }) {
  return (
    <li>
      <details className="group">
        <summary className="flex cursor-pointer list-none items-center gap-2.5 px-5 py-2.5 outline-none hover:bg-muted/60 focus-visible:bg-accent [&::-webkit-details-marker]:hidden">
          <ChevronRight
            aria-hidden
            className="size-3.5 shrink-0 text-muted-foreground transition-transform group-open:rotate-90"
          />
          <span
            className={cn(
              "rounded px-1.5 py-0.5 text-xs font-semibold tabular-nums",
              statusTone(entry.status),
            )}
          >
            {entry.status}
          </span>
          <span className="min-w-0 flex-1 font-mono text-xs wrap-anywhere">
            {entry.method} {entry.path.replace("/api/v1", "")}
          </span>
          <span className="text-xs whitespace-nowrap text-muted-foreground tabular-nums">
            {entry.ms} ms
          </span>
        </summary>
        <div className="space-y-3 px-5 pt-1 pb-4">
          {entry.request !== null && <Body title="Sent" value={entry.request} />}
          <Body title="Received" value={entry.response} />
        </div>
      </details>
    </li>
  );
}

function Body({ title, value }: { title: string; value: unknown }) {
  return (
    <div>
      <h3 className="mb-1 text-xs font-medium text-muted-foreground">{title}</h3>
      <pre className="max-h-80 overflow-auto rounded-md bg-muted p-3 font-mono text-xs leading-relaxed">
        {value === null ? "No body" : JSON.stringify(value, null, 2)}
      </pre>
    </div>
  );
}
