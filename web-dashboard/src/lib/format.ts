const relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto' })
const absolute = new Intl.DateTimeFormat('en', { dateStyle: 'medium', timeStyle: 'short' })
const clock = new Intl.DateTimeFormat('en', { timeStyle: 'short' })

const UNITS: [Intl.RelativeTimeFormatUnit, number][] = [
  ['year', 365 * 24 * 3600],
  ['month', 30 * 24 * 3600],
  ['day', 24 * 3600],
  ['hour', 3600],
  ['minute', 60],
]

/** "5 minutes ago", "in 2 hours"; "Never" without a time. */
export function timeAgo(iso: string | null | undefined, now: Date = new Date()): string {
  if (!iso) return 'Never'
  const seconds = Math.round((new Date(iso).getTime() - now.getTime()) / 1000)
  for (const [unit, size] of UNITS) {
    if (Math.abs(seconds) >= size) {
      return relative.format(Math.trunc(seconds / size), unit)
    }
  }
  return Math.abs(seconds) < 10 ? 'just now' : relative.format(seconds, 'second')
}

export function dateTime(iso: string | null | undefined): string {
  return iso ? absolute.format(new Date(iso)) : '—'
}

/** "2:05 PM": the time of day alone. */
export function timeOfDay(iso: string): string {
  return clock.format(new Date(iso))
}

/** "14:05" until the given time, or "0:00" once it has passed. */
export function countdown(iso: string, now: Date = new Date()): string {
  const total = Math.max(0, Math.floor((new Date(iso).getTime() - now.getTime()) / 1000))
  const minutes = Math.floor(total / 60)
  const seconds = total % 60
  return `${minutes}:${seconds.toString().padStart(2, '0')}`
}

/** "DEVICE_ENROLLMENT_REQUESTED" or "device_not_pending" -> "Device enrollment requested", "Device not pending". */
export function humanize(constant: string): string {
  const words = constant.toLowerCase().split('_').join(' ')
  return words.charAt(0).toUpperCase() + words.slice(1)
}

/** The first 8 characters of an ID or key, enough to tell rows apart at a glance. */
export function shortId(id: string): string {
  return id.length > 8 ? `${id.slice(0, 8)}…` : id
}

/** An authenticator key in groups of four, as people type it: "ABCD EFGH …". */
export function groupSecret(secret: string): string {
  return secret.replace(/(.{4})(?=.)/g, '$1 ')
}

/** How many bytes a password takes: the API refuses more than 72 (bcrypt reads no further). */
export function utf8Length(text: string): number {
  return new TextEncoder().encode(text).length
}
