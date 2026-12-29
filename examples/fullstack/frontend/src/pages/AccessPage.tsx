import { Check, RefreshCw, X } from "lucide-react";

import { Notice } from "@/components/form";
import { PageHeader, Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useData } from "@/hooks/data";

import { api } from "../api/auth";
import { ApiError } from "../api/client";
import { useUser } from "../session/SessionContext";

const RULES = [
  { path: "signed-in", needs: "Any signed-in user", code: "CurrentUser" },
  { path: "verified", needs: "A verified email", code: "VerifiedUser" },
  { path: "editor", needs: "The editor role", code: 'require_role("editor")' },
  {
    path: "publish",
    needs: "A role with the articles:publish permission",
    code: 'require_permission("articles:publish")',
  },
  { path: "superuser", needs: "A superuser", code: "SuperUser" },
];

async function tryRule(path: string): Promise<boolean> {
  try {
    await api.tryAccess(path);
    return true;
  } catch (error) {
    if (error instanceof ApiError && error.status === 403) return false;
    throw error;
  }
}

const tryAll = () => Promise.all(RULES.map((rule) => tryRule(rule.path)));

export function AccessPage() {
  const user = useUser();
  const results = useData(tryAll);
  const claims = useData(api.tokenClaims);
  return (
    <>
      <PageHeader title="Access">
        What {user.email} is allowed to open. A superuser passes every role and permission check.
      </PageHeader>
      <Section
        title="What you can reach"
        action={
          <Button type="button" variant="outline" onClick={() => void results.reload()}>
            <RefreshCw />
            Check again
          </Button>
        }
      >
        {results.error && <Notice kind="error">{results.error}</Notice>}
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Needs</TableHead>
              <TableHead className="hidden sm:table-cell">Dependency</TableHead>
              <TableHead className="text-right">You</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {RULES.map((rule, i) => (
              <TableRow key={rule.path}>
                <TableCell className="py-3 font-medium whitespace-normal">
                  {rule.needs}
                  <code className="mt-1 block font-mono text-xs font-normal wrap-anywhere text-muted-foreground sm:hidden">
                    {rule.code}
                  </code>
                </TableCell>
                <TableCell className="hidden font-mono text-xs sm:table-cell">{rule.code}</TableCell>
                <TableCell className="text-right">
                  <Verdict allowed={results.data?.[i]} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Section>

      <Section
        title="Inside your access token"
        description="The token is in a cookie this page cannot read, so the API reports what it holds. Custom claims are under extra."
      >
        {claims.error && <Notice kind="error">{claims.error}</Notice>}
        {claims.data && (
          <pre className="overflow-x-auto rounded-lg bg-muted p-4 font-mono text-xs leading-relaxed">
            {JSON.stringify(claims.data, null, 2)}
          </pre>
        )}
      </Section>
    </>
  );
}

function Verdict({ allowed }: { allowed: boolean | undefined }) {
  if (allowed === undefined) return <Skeleton className="ml-auto h-6 w-20" />;
  return allowed ? (
    <Badge className="h-6 bg-success/14 text-success">
      <Check aria-hidden />
      Allowed
    </Badge>
  ) : (
    <Badge variant="destructive" className="h-6">
      <X aria-hidden />
      Refused
    </Badge>
  );
}
