import { MailOpen, RefreshCw } from "lucide-react";

import { Notice } from "@/components/form";
import { PageHeader } from "@/components/page";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { useData } from "@/hooks/data";
import { when } from "@/lib/format";

import { api } from "../api/auth";

export function InboxPage() {
  const { data, error, reload } = useData(api.inbox);
  return (
    <>
      <PageHeader title="Inbox">
        Emails sent by this app.
      </PageHeader>
      <Button type="button" variant="outline" size="lg" onClick={() => void reload()}>
        <RefreshCw />
        Check for mail
      </Button>
      <div className="mt-5 space-y-4">
        {error && <Notice kind="error">{error}</Notice>}
        {data?.length === 0 && (
          <Empty className="border border-dashed">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <MailOpen />
              </EmptyMedia>
              <EmptyTitle>No mail yet</EmptyTitle>
              <EmptyDescription>Create an account or reset a password to get some.</EmptyDescription>
            </EmptyHeader>
          </Empty>
        )}
        {data?.map((mail) => (
          <Card key={mail.link}>
            <CardContent className="space-y-3">
              <div className="flex flex-wrap items-baseline justify-between gap-x-4">
                <h2 className="font-heading text-lg font-semibold">{mail.subject}</h2>
                <time className="text-muted-foreground">{when(mail.sent_at)}</time>
              </div>
              <p className="text-muted-foreground">To {mail.to}</p>
              <p>{mail.text}</p>
              <Button asChild size="lg">
                <a href={mail.link}>Open the link</a>
              </Button>
            </CardContent>
          </Card>
        ))}
      </div>
    </>
  );
}
