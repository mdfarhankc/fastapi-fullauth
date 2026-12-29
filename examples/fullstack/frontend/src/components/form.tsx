import { CircleAlert, CircleCheck, Clock, Eye, EyeOff } from "lucide-react";
import { useId, useState, type ComponentProps, type FormEvent, type ReactNode } from "react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { cn } from "@/lib/utils";

interface TextFieldProps extends ComponentProps<"input"> {
  label: string;
  hint?: string;
}

export function TextField({ label, hint, type, className, ...input }: TextFieldProps) {
  const id = useId();
  const [visible, setVisible] = useState(false);
  const secret = type === "password";
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <div className="relative">
        <Input
          id={id}
          type={secret && visible ? "text" : type}
          aria-describedby={hint ? `${id}-hint` : undefined}
          className={cn("h-10 bg-card", secret && "pr-11", className)}
          {...input}
        />
        {secret && (
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="absolute top-1 right-1 text-muted-foreground"
            aria-label={visible ? "Hide characters" : "Show characters"}
            onClick={() => setVisible(!visible)}
          >
            {visible ? <EyeOff /> : <Eye />}
          </Button>
        )}
      </div>
      {hint && <FieldDescription id={`${id}-hint`}>{hint}</FieldDescription>}
    </Field>
  );
}

export function NewPasswordField({ label = "Password" }: { label?: string }) {
  return (
    <TextField
      label={label}
      name="new_password"
      type="password"
      autoComplete="new-password"
      minLength={8}
      hint="At least 8 characters."
      required
    />
  );
}

const NOTICES = {
  ok: { icon: CircleCheck, tone: "border-success/40 bg-success/8 *:[svg]:text-success" },
  error: {
    icon: CircleAlert,
    tone: "border-destructive/40 bg-destructive/8 *:[svg]:text-destructive",
  },
  wait: { icon: Clock, tone: "border-waiting/60 bg-waiting/12" },
};

interface NoticeProps {
  kind: keyof typeof NOTICES;
  children: ReactNode;
}

export function Notice({ kind, children }: NoticeProps) {
  const { icon: Icon, tone } = NOTICES[kind];
  return (
    <Alert role={kind === "error" ? "alert" : "status"} className={cn("px-3 py-2.5", tone)}>
      <Icon />
      <AlertDescription className="text-foreground">{children}</AlertDescription>
    </Alert>
  );
}

interface FormProps {
  onSubmit: (values: Record<string, string>, form: HTMLFormElement) => Promise<unknown>;
  action: { busy: boolean; error: string | null; run: (w: () => Promise<unknown>) => void };
  submit: string;
  variant?: ComponentProps<typeof Button>["variant"];
  /** Stretch the button, for narrow sign-in cards. */
  wide?: boolean;
  children?: ReactNode;
}

export function Form({ onSubmit, action, submit, variant, wide, children }: FormProps) {
  function handle(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = Object.fromEntries(new FormData(form)) as Record<string, string>;
    action.run(() => onSubmit(values, form));
  }
  return (
    <form onSubmit={handle}>
      <FieldGroup>
        {children}
        {action.error && <Notice kind="error">{action.error}</Notice>}
        <Button
          variant={variant}
          className={cn("h-10 px-4", wide ? "w-full" : "w-fit")}
          disabled={action.busy}
        >
          {action.busy && <Spinner />}
          {submit}
        </Button>
      </FieldGroup>
    </form>
  );
}
