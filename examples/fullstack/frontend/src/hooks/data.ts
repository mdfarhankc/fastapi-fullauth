import { useCallback, useEffect, useRef, useState } from "react";

/** Thrown when someone closes a prompt. Not an error worth showing. */
export class Cancelled extends Error {}

const messageOf = (error: unknown) =>
  error instanceof Error ? error.message : "Something went wrong. Try again.";

/** Runs one thing at a time and keeps what went wrong, for a form or a button. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = useCallback(async (work: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await work();
    } catch (caught) {
      if (!(caught instanceof Cancelled)) setError(messageOf(caught));
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, run };
}

/** Loads data on mount; `reload` fetches it again after a change. */
export function useData<T>(load: () => Promise<T>) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const loader = useRef(load);

  const reload = useCallback(async () => {
    try {
      setData(await loader.current());
      setError(null);
    } catch (caught) {
      setError(messageOf(caught));
    }
  }, []);
  useEffect(() => void reload(), [reload]);
  return { data, error, reload };
}

/** Names the browser tab after the page. */
export function useTitle(title: string) {
  useEffect(() => {
    document.title = `${title} - FullAuth`;
  }, [title]);
}

/** Like an effect on mount, but once even in StrictMode: single-use tokens fail
 * on the second try. */
export function useOnce(work: () => void) {
  const done = useRef(false);
  useEffect(() => {
    if (done.current) return;
    done.current = true;
    work();
  });
}

/** Reads the token an email link carries in its fragment, then removes it from
 * the address bar and history. */
export function useFragmentToken(): string | null {
  const [token] = useState(() => new URLSearchParams(location.hash.slice(1)).get("token"));
  useEffect(() => {
    history.replaceState(history.state, "", location.pathname);
  }, []);
  return token;
}
