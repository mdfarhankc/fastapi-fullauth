import { useId } from "react";

import { Field, FieldLabel } from "@/components/ui/field";
import { InputOTP, InputOTPGroup, InputOTPSlot } from "@/components/ui/input-otp";

/** Six boxes for an authenticator code. Submits its form once they are full. */
export function CodeField({ label, autoFocus }: { label: string; autoFocus?: boolean }) {
  const id = useId();
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <InputOTP
        id={id}
        name="code"
        maxLength={6}
        pattern="[0-9]*"
        inputMode="numeric"
        autoComplete="one-time-code"
        autoFocus={autoFocus}
        onComplete={() => {
          // After this render, so the form reads all six digits.
          setTimeout(() => (document.getElementById(id) as HTMLInputElement).form?.requestSubmit());
        }}
        required
      >
        <InputOTPGroup>
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <InputOTPSlot key={i} index={i} className="size-11 bg-card text-lg font-semibold" />
          ))}
        </InputOTPGroup>
      </InputOTP>
    </Field>
  );
}
