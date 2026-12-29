import { Link } from "react-router";

import { AuthCard } from "@/components/page";
import { Button } from "@/components/ui/button";

export function NotFoundPage() {
  return (
    <AuthCard title="There is no page here" description="The address may be mistyped or out of date.">
      <Button asChild size="lg">
        <Link to="/">Go to the start</Link>
      </Button>
    </AuthCard>
  );
}
