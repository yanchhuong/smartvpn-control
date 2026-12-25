import { useSearchParams } from 'react-router'

/**
 * Keeps a filter in the address, so it survives a reload and can be sent to a colleague. Changing a filter returns to
 * page 1. Only for what anyone in the organization may see: never a code, a key or a password.
 */
export function useParam(key: string, fallback = ''): [string, (value: string) => void] {
  const [params, setParams] = useSearchParams()
  return [
    params.get(key) ?? fallback,
    (value) =>
      setParams(
        (old) => {
          const next = new URLSearchParams(old)
          if (value && value !== fallback) next.set(key, value)
          else next.delete(key)
          if (key !== 'page') next.delete('page')
          return next
        },
        { replace: true },
      ),
  ]
}
