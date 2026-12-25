import { utf8Length } from '../lib/format'
import { Field } from './ui'

/** The API's rules (cloud-api: auth/AuthService.java). Checked here to say so early; the API decides. */
export const MIN_PASSWORD_LENGTH = 12
const MAX_PASSWORD_BYTES = 72

/** Why this new password would be refused, or undefined when it may be sent. */
export function passwordProblem(current: string, next: string, repeat: string): string | undefined {
  if (next.length < MIN_PASSWORD_LENGTH) return `The new password must have at least ${MIN_PASSWORD_LENGTH} characters.`
  if (utf8Length(next) > MAX_PASSWORD_BYTES) return 'The new password is too long.'
  if (next === current) return 'The new password must differ from the current one.'
  if (next !== repeat) return 'The two new passwords are not the same.'
  return undefined
}

/**
 * The account's email in a hidden field, first in a password form, so a password manager saves the password for the
 * right account (Chrome looks for it before the password fields).
 */
export function UsernameField({ email }: { email: string }) {
  return <input type="email" name="username" autoComplete="username" value={email} readOnly hidden />
}

/** The new password, twice. Put UsernameField before the form's first password field. */
export function NewPasswordFields({
  next,
  repeat,
  onNext,
  onRepeat,
}: {
  next: string
  repeat: string
  onNext: (value: string) => void
  onRepeat: (value: string) => void
}) {
  return (
    <>
      <Field
        label="New password"
        type="password"
        autoComplete="new-password"
        required
        minLength={MIN_PASSWORD_LENGTH}
        help={`At least ${MIN_PASSWORD_LENGTH} characters. A few unrelated words make a good one.`}
        value={next}
        onChange={(e) => onNext(e.target.value)}
      />
      <Field label="New password again" type="password" autoComplete="new-password" required value={repeat} onChange={(e) => onRepeat(e.target.value)} />
    </>
  )
}
