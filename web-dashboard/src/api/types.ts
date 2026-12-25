// What the Cloud API's console endpoints answer (docs/design/cloud-api-slice-3.md §6).
// Times are ISO-8601 text; IDs are UUIDs.

/** A console user's role in their organization (D-SVPN-020). */
export type Role = 'OWNER' | 'ADMIN' | 'AUDITOR' | 'VIEWER'

/** What a new console user still has to do before anything else is allowed. */
export type SetupStep = 'password' | 'mfa'

export interface Me {
  id: string
  tenantId: string
  email: string
  role: Role
  mfaEnabled: boolean
  mustChangePassword: boolean
  setupRequired: SetupStep[]
}

/** The secret for an authenticator app. The API gives it once. */
export interface MfaSetup {
  secret: string
  otpauthUri: string
}

export type DeviceStatus = 'PENDING' | 'APPROVED' | 'REJECTED' | 'REVOKED'

/** A device as its tenant's administrators see it. Public keys only: Cloud never has the private ones. */
export interface Device {
  id: string
  name: string
  status: DeviceStatus
  /** The SHA-256 of the device's identity public key (Base64url). */
  identityKeyId: string
  wireguardPublicKey: string
  enrolledAt: string
  decidedAt: string | null
  decidedBy: string | null
  revokedAt: string | null
  revokedBy: string | null
  /** When the device last sent Cloud a signed request. Not whether a tunnel is up. */
  lastSeenAt: string | null
  /**
   * The device's address inside the organization's private network (D-SVPN-018), such as 100.97.1.0. Given when the
   * device is approved and kept for life; a revoked device keeps it on record. Null for a waiting or rejected device.
   */
  tunnelAddress: string | null
  /** Where other devices can reach it, IP:port, as the device itself reported. Null if it only connects out. */
  endpoint: string | null
}

export type EnrollmentCodeStatus = 'ACTIVE' | 'USED' | 'REVOKED' | 'EXPIRED'

/**
 * What a code is for (Phase 2 slice 2.1): a device enrolls with a DEVICE code, a Local Server registers with a SERVER
 * code, and neither works for the other. The API makes a DEVICE code when none is asked for.
 */
export type EnrollmentCodeKind = 'DEVICE' | 'SERVER'

/** An enrollment code as listed: never the code itself. */
export interface EnrollmentCode {
  id: string
  label: string | null
  kind: EnrollmentCodeKind
  status: EnrollmentCodeStatus
  createdAt: string
  expiresAt: string
  usedAt: string | null
  revokedAt: string | null
}

/** A new enrollment code. The only answer that carries `code`. */
export interface CreatedEnrollmentCode {
  id: string
  code: string
  label: string | null
  kind: EnrollmentCodeKind
  createdAt: string
  expiresAt: string
}

export type ServerStatus = 'PENDING' | 'APPROVED' | 'REJECTED' | 'REVOKED'

/**
 * A Local Server as its tenant's console users see it (D-SVPN-024). Its identity key's ID only: the Local Server keeps
 * its private key, and Cloud never has it.
 */
export interface Server {
  id: string
  name: string
  status: ServerStatus
  /** The SHA-256 of the server's identity public key (Base64url). */
  identityKeyId: string
  registeredAt: string
  decidedAt: string | null
  decidedBy: string | null
  revokedAt: string | null
  revokedBy: string | null
  /** When the server last sent Cloud a signed request. Not whether a tunnel is up. */
  lastSeenAt: string | null
}

export type ConnectionStatus = 'ACTIVE' | 'REMOVED'

/** Permission for two approved devices to be each other's VPN peer. Not whether a tunnel is up. */
export interface Connection {
  id: string
  deviceAId: string
  deviceBId: string
  status: ConnectionStatus
  createdAt: string
  createdBy: string | null
  removedAt: string | null
  removedBy: string | null
}

export type ActorType = 'ADMIN' | 'DEVICE' | 'SERVER' | 'ANONYMOUS' | 'OPERATOR' | 'SYSTEM'

export interface AuditEvent {
  /** Rising number: `before` of the next, older page. */
  seq: number
  id: string
  occurredAt: string
  actorType: ActorType
  actorId: string | null
  action: string
  targetType: string | null
  targetId: string | null
  outcome: 'SUCCESS' | 'FAILURE'
  reason: string | null
  details: Record<string, string>
}

/** Someone who may sign in to the console. Never a password or a two-step sign-in secret. */
export interface ConsoleUser {
  id: string
  email: string
  role: Role
  enabled: boolean
  mfaEnabled: boolean
  /** Still has the temporary password: has not finished first sign-in. */
  mustChangePassword: boolean
  createdAt: string
  /** The console user who added them; null when Smart Axus did. */
  createdBy: string | null
}

/** A new console user, or one whose sign-in was reset. The only answer that carries `temporaryPassword`. */
export interface ConsoleUserWithPassword {
  user: ConsoleUser
  temporaryPassword: string
}
