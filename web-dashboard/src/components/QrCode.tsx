import qrcode from 'qrcode-generator'
import { useMemo } from 'react'

/** The light margin around a QR code that scanners need: 4 modules (ISO/IEC 18004). */
const QUIET_ZONE = 4

/** The dark modules of `value`'s QR code (error correction M, the smallest version that holds it), as rows of booleans. */
export function qrModules(value: string): boolean[][] {
  const qr = qrcode(0, 'M')
  // Byte mode takes each character as one byte: the values shown here (otpauth links) are ASCII, as the Cloud API
  // percent-encodes the email in them.
  qr.addData(value, 'Byte')
  qr.make()
  const count = qr.getModuleCount()
  return Array.from({ length: count }, (_, r) => Array.from({ length: count }, (_, c) => qr.isDark(r, c)))
}

/**
 * `value` as a QR code, for a phone's camera. qrcode-generator makes the grid; it is drawn here as one SVG path,
 * so nothing is put in the page as HTML. Black on white with its margin, whatever the theme.
 */
export function QrCode({ value, label, size = 176 }: { value: string; label: string; size?: number }) {
  const { side, path } = useMemo(() => {
    const modules = qrModules(value)
    let d = ''
    modules.forEach((row, r) =>
      row.forEach((dark, c) => {
        if (dark) d += `M${c + QUIET_ZONE} ${r + QUIET_ZONE}h1v1h-1z`
      }),
    )
    return { side: modules.length + 2 * QUIET_ZONE, path: d }
  }, [value])
  return (
    <svg role="img" aria-label={label} viewBox={`0 0 ${side} ${side}`} width={size} height={size} shapeRendering="crispEdges" className="mx-auto rounded-control">
      <rect width={side} height={side} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  )
}
