import { createContext, use, useEffect, useMemo, useState, type ReactNode } from "react";

import { Spinner } from "@/components/ui/spinner";

import { api } from "../api/auth";
import { ApiError, whenSignedOut } from "../api/client";
import type { Meta, User } from "../api/types";

interface Session {
  user: User | null;
  demo: Meta["demo"];
  /** Set when the user chose to leave, with anything the sign-in page should say.
   * Null when the session simply ran out, so sign-in can return them to their page. */
  farewell: { notice?: string } | null;
  setUser: (user: User) => void;
  endSession: (notice?: string) => void;
}

/** The session cookies are invisible to this page. This remembers that there may
 * be some, so a first visit does not begin with a round of refused requests. */
const HINT = "demo-signed-in";

const SessionContext = createContext<Session | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [farewell, setFarewell] = useState<Session["farewell"]>(null);
  const [meta, setMeta] = useState<Meta | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    whenSignedOut(() => {
      localStorage.removeItem(HINT);
      setUser(null);
    });
    async function load() {
      // First, because it also sets the CSRF cookie every later POST needs.
      const loaded = await api.meta();
      try {
        if (localStorage.getItem(HINT)) setUser(await api.me());
      } catch (error) {
        if (!(error instanceof ApiError && error.status === 401)) throw error;
      }
      setMeta(loaded);
    }
    load().catch(() => setFailed(true));
  }, []);

  const session = useMemo(
    () => ({
      user,
      demo: meta?.demo ?? null,
      farewell,
      setUser: (next: User) => {
        localStorage.setItem(HINT, "1");
        setUser(next);
        setFarewell(null);
      },
      endSession: (notice?: string) => {
        localStorage.removeItem(HINT);
        setUser(null);
        setFarewell({ notice });
      },
    }),
    [user, meta, farewell],
  );

  if (failed) {
    return (
      <p className="p-12" role="alert">
        The API is not answering. Check that the backend is running, then reload.
      </p>
    );
  }
  if (!meta) return (
      <div className="grid min-h-svh place-items-center">
        <Spinner className="size-6" />
      </div>
    );
  return <SessionContext value={session}>{children}</SessionContext>;
}

export function useSession(): Session {
  const session = use(SessionContext);
  if (!session) throw new Error("useSession needs a SessionProvider above it");
  return session;
}

/** For pages that only render behind RequireUser. */
export function useUser(): User {
  const { user } = useSession();
  if (!user) throw new Error("useUser needs a signed-in user");
  return user;
}
