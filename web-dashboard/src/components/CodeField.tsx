import { Field } from './ui'

/** The 6-digit code of an authenticator app: one numeric field the browser and phone can fill in. */
export function CodeField({ value, onChange, autoFocus }: { value: string; onChange: (code: string) => void; autoFocus?: boolean }) {
  return (
    <Field
      label="Code from the authenticator app"
      help="The 6 digits the app shows for Smart VPN."
      inputMode="numeric"
      autoComplete="one-time-code"
      pattern="[0-9]{6}"
      maxLength={6}
      required
      autoFocus={autoFocus}
      value={value}
      onChange={(e) => onChange(e.target.value.replace(/\D/g, '').slice(0, 6))}
    />
  )
}
