import { Plus, X } from "lucide-react";
import { useState, type FormEvent } from "react";
import { toast } from "sonner";

import { Notice } from "@/components/form";
import { PageHeader, Section, UserAvatar } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useAction, useData } from "@/hooks/data";
import { cn } from "@/lib/utils";

import { api } from "../api/auth";
import type { AdminUser } from "../api/types";
import { useUser } from "../session/SessionContext";

/** What this app checks for. The library accepts any name. */
const PERMISSIONS: Record<string, string> = {
  "articles:write": "Write articles",
  "articles:publish": "Publish articles",
  "articles:delete": "Delete articles",
};

type Change = (work: () => Promise<unknown>, done: string) => void;

export function AdminPage() {
  const users = useData(api.users);
  const roles = useData(api.roles);
  const action = useAction();
  const problem = users.error ?? roles.error ?? action.error;

  const change: Change = (work, done) =>
    action.run(async () => {
      await work();
      await Promise.all([users.reload(), roles.reload()]);
      toast.success(done);
    });

  return (
    <>
      <PageHeader title="Admin">
        Give people roles, and decide what each role can do. Changes apply at once.
      </PageHeader>
      {problem && (
        <div className="mb-5">
          <Notice kind="error">{problem}</Notice>
        </div>
      )}
      <Section title="Users">
        <ul className="divide-y rounded-lg border empty:hidden">
          {users.data?.map((user) => (
            <UserRow key={user.id} user={user} change={change} />
          ))}
        </ul>
        <datalist id="known-roles">
          {roles.data?.map((name) => (
            <option key={name} value={name} />
          ))}
        </datalist>
      </Section>
      {roles.data?.map((role) => (
        <RolePermissions key={role} role={role} />
      ))}
    </>
  );
}

function UserRow({ user, change }: { user: AdminUser; change: Change }) {
  const me = useUser();
  const name = user.display_name || user.email;
  return (
    <li data-testid={user.email} className="flex gap-3 p-4">
      <UserAvatar name={name} />
      <div className="min-w-0 flex-1 space-y-3">
        <div className="flex items-start gap-3">
          <div className={cn("min-w-0 flex-1", !user.is_active && "opacity-60")}>
            <p className="font-medium wrap-anywhere">{name}</p>
            <p className="text-muted-foreground wrap-anywhere">
              {user.email}
              {!user.is_verified && ", email not verified"}
              {!user.is_active && ", disabled"}
            </p>
          </div>
          {user.id !== me.id && (
            <Button
              type="button"
              variant="outline"
              onClick={() =>
                change(
                  () => api.setActive(user.id, !user.is_active),
                  user.is_active ? `${name} is disabled` : `${name} is enabled`,
                )
              }
            >
              {user.is_active ? "Disable" : "Enable"}
            </Button>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {user.is_superuser && <Badge className="h-7 px-3">Superuser</Badge>}
          {user.roles.map((role) => (
            <Removable
              key={role}
              name={role}
              label={`Remove role ${role}`}
              onRemove={() => change(() => api.removeRole(user.id, role), `Removed ${role}`)}
            />
          ))}
          <AddForm
            label={`Add a role to ${user.email}`}
            placeholder="Add a role"
            list="known-roles"
            onAdd={(role) => change(() => api.assignRole(user.id, role), `Gave ${name} ${role}`)}
          />
        </div>
      </div>
    </li>
  );
}

function RolePermissions({ role }: { role: string }) {
  const permissions = useData(() => api.permissions(role));
  const action = useAction();
  const change: Change = (work, done) =>
    action.run(async () => {
      await work();
      await permissions.reload();
      toast.success(done);
    });
  const problem = permissions.error ?? action.error;
  const held = permissions.data ?? [];

  function toggle(name: string, allow: boolean) {
    const work = allow ? api.assignPermission : api.removePermission;
    change(() => work(role, name), `Saved what ${role} can do`);
  }

  return (
    <Section title={`What ${role} can do`}>
      <ul className="space-y-3">
        {[...new Set([...Object.keys(PERMISSIONS), ...held])].map((name) => (
          <li key={name}>
            <Field orientation="horizontal">
              <Checkbox
                id={`${role}-${name}`}
                checked={held.includes(name)}
                disabled={!permissions.data || action.busy}
                onCheckedChange={(checked) => toggle(name, checked === true)}
              />
              <FieldLabel htmlFor={`${role}-${name}`}>
                {PERMISSIONS[name] ?? name}
                <code className="font-mono text-xs font-normal text-muted-foreground">{name}</code>
              </FieldLabel>
            </Field>
          </li>
        ))}
      </ul>
      {problem && <Notice kind="error">{problem}</Notice>}
    </Section>
  );
}

interface RemovableProps {
  name: string;
  label: string;
  onRemove: () => void;
}

function Removable({ name, label, onRemove }: RemovableProps) {
  return (
    <Badge asChild variant="secondary" className="h-7 cursor-pointer px-3 hover:bg-accent">
      <button type="button" aria-label={label} title={label} onClick={onRemove}>
        {name}
        <X aria-hidden />
      </button>
    </Badge>
  );
}

interface AddFormProps {
  label: string;
  placeholder: string;
  list?: string;
  onAdd: (value: string) => void;
}

function AddForm({ label, placeholder, list, onAdd }: AddFormProps) {
  const [value, setValue] = useState("");
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!value.trim()) return;
    onAdd(value.trim());
    setValue("");
  }
  return (
    <form onSubmit={submit} className="flex min-w-0 gap-1.5">
      <Input
        aria-label={label}
        placeholder={placeholder}
        list={list}
        value={value}
        onChange={(event) => setValue(event.target.value)}
        maxLength={100}
        className="w-40 min-w-0"
      />
      <Button variant="outline">
        <Plus aria-hidden />
        Add
      </Button>
    </form>
  );
}
