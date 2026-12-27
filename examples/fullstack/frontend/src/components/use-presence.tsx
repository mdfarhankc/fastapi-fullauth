import { useState } from "react";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Cancelled, useAction } from "@/hooks/data";

import { ApiError } from "../api/client";
import { Form, TextField } from "./form";

type Guarded<T> = (password?: string) => Promise<T>;

interface Prompt {
  retry: (password: string) => Promise<void>;
  cancel: () => void;
}

const needsPresence = (error: unknown) => error instanceof ApiError && error.status === 403;

/** Changing how an account is reached needs a recent sign-in. The server decides:
 * try without a password, and ask for it only when the answer is 403. */
export function usePresence() {
  const [prompt, setPrompt] = useState<Prompt | null>(null);

  async function confirm<T>(work: Guarded<T>): Promise<T> {
    try {
      return await work();
    } catch (error) {
      if (!needsPresence(error)) throw error;
    }
    return new Promise<T>((resolve, reject) => {
      setPrompt({
        cancel() {
          setPrompt(null);
          reject(new Cancelled());
        },
        async retry(password) {
          try {
            resolve(await work(password));
          } catch (error) {
            // A wrong password keeps the prompt open; anything else is the caller's.
            if (needsPresence(error)) throw error;
            reject(error);
          }
          setPrompt(null);
        },
      });
    });
  }

  return { confirm, dialog: prompt && <PresenceDialog prompt={prompt} /> };
}

function PresenceDialog({ prompt }: { prompt: Prompt }) {
  const action = useAction();
  return (
    <Dialog open onOpenChange={(open) => !open && prompt.cancel()}>
      <DialogContent showCloseButton={false} className="gap-5 p-6">
        <DialogHeader>
          <DialogTitle className="text-xl font-semibold">Confirm it's you</DialogTitle>
          <DialogDescription>
            You signed in a while ago. Enter your password to make this change. No password on this
            account? Sign out, sign in again and retry.
          </DialogDescription>
        </DialogHeader>
        <Form
          action={action}
          submit="Confirm"
          wide
          onSubmit={(values) => prompt.retry(values.password ?? "")}
        >
          <TextField
            label="Current password"
            name="password"
            type="password"
            autoComplete="current-password"
            autoFocus
            required
          />
        </Form>
        <Button type="button" variant="ghost" onClick={prompt.cancel}>
          Cancel
        </Button>
      </DialogContent>
    </Dialog>
  );
}
