import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";

import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { useTitle } from "@/hooks/data";

export function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  useTitle(title);
  return (
    <header className="mb-8 space-y-2">
      <h1 className="font-heading text-3xl font-bold tracking-tight text-balance">{title}</h1>
      {children && <p className="max-w-[62ch] text-muted-foreground">{children}</p>}
    </header>
  );
}

interface SectionProps {
  icon?: LucideIcon;
  title: string;
  description?: ReactNode;
  action?: ReactNode;
  children?: ReactNode;
}

export function Section({ icon: Icon, title, description, action, children }: SectionProps) {
  return (
    <Card className="mb-5 [--card-spacing:--spacing(5)]">
      <CardHeader>
        <CardTitle className="flex items-center gap-2.5 text-lg font-semibold">
          {Icon && <Icon className="size-5 text-primary" aria-hidden />}
          <h2>{title}</h2>
        </CardTitle>
        {description && <CardDescription>{description}</CardDescription>}
        {action && <CardAction>{action}</CardAction>}
      </CardHeader>
      {children && <CardContent className="space-y-4">{children}</CardContent>}
    </Card>
  );
}

/** Rows inside a Section. */
export function Rows({ children }: { children: ReactNode }) {
  return <ul className="divide-y rounded-lg border empty:hidden">{children}</ul>;
}

interface RowProps {
  icon?: LucideIcon;
  title: ReactNode;
  detail?: ReactNode;
  action?: ReactNode;
}

export function Row({ icon: Icon, title, detail, action }: RowProps) {
  return (
    <li className="flex items-center gap-3 px-3.5 py-3">
      {Icon && (
        <span className="grid size-9 shrink-0 place-items-center rounded-md bg-secondary text-secondary-foreground">
          <Icon className="size-4.5" aria-hidden />
        </span>
      )}
      <div className="min-w-0 flex-1">
        <p className="font-medium wrap-anywhere">{title}</p>
        {detail && <p className="text-muted-foreground wrap-anywhere">{detail}</p>}
      </div>
      {action}
    </li>
  );
}

/** The narrow column used while signed out. */
export function AuthCard({
  title,
  description,
  children,
  footer,
}: {
  title: string;
  description?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
}) {
  useTitle(title);
  return (
    <div className="mx-auto w-full max-w-md">
      <Card className="[--card-spacing:--spacing(7)]">
        <CardHeader>
          <h1 className="font-heading text-2xl font-bold tracking-tight">{title}</h1>
          {description && <CardDescription>{description}</CardDescription>}
        </CardHeader>
        {children && <CardContent className="space-y-5">{children}</CardContent>}
      </Card>
      {footer && <p className="mt-5 text-center text-sm text-muted-foreground">{footer}</p>}
    </div>
  );
}

export function UserAvatar({ name }: { name: string }) {
  const initials = name
    .split(/[\s@.]+/)
    .slice(0, 2)
    .map((part) => part.charAt(0).toUpperCase())
    .join("");
  return (
    <span
      aria-hidden
      className="grid size-9 shrink-0 place-items-center rounded-full bg-primary/12 text-xs font-semibold text-primary"
    >
      {initials}
    </span>
  );
}
