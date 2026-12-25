import { useSearchParams } from "react-router-dom";

/** Keeps a filter in the URL, so it survives a refresh and can be sent to a colleague. Changing a filter returns to page 1. */
export function useParam(key: string, fallback = ""): [string, (v: string) => void] {
  const [params, setParams] = useSearchParams();
  return [params.get(key) ?? fallback, (v) => setParams((old) => {
    const next = new URLSearchParams(old);
    if (v && v !== fallback) next.set(key, v); else next.delete(key);
    if (key !== "page") next.delete("page");
    return next;
  }, { replace: true })];
}
