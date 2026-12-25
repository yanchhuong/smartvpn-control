import { useCallback, useEffect, useState } from 'react'

export interface Result<T> {
  data: T | undefined
  error: Error | undefined
  loading: boolean
  reload: () => void
}

/**
 * Loads from a function of api/client.ts and reloads on demand, and every refreshMs milliseconds
 * while the page is visible if refreshMs is given. The last data stays shown while a reload runs.
 * `source` must stay the same between renders: a function defined outside the component.
 */
export function useApi<T>(source: () => Promise<T>, refreshMs?: number): Result<T> {
  const [data, setData] = useState<T>()
  const [error, setError] = useState<Error>()
  const [loading, setLoading] = useState(true)
  const [version, setVersion] = useState(0)

  useEffect(() => {
    if (!refreshMs) return
    const timer = window.setInterval(() => {
      if (document.visibilityState !== 'hidden') setVersion((v) => v + 1)
    }, refreshMs)
    return () => window.clearInterval(timer)
  }, [refreshMs])

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    source()
      .then((d) => {
        if (!cancelled) {
          setData(d)
          setError(undefined)
        }
      })
      .catch((e: unknown) => !cancelled && setError(e instanceof Error ? e : new Error(String(e))))
      .finally(() => !cancelled && setLoading(false))
    return () => {
      cancelled = true
    }
  }, [source, version])

  const reload = useCallback(() => setVersion((v) => v + 1), [])
  return { data, error, loading, reload }
}
