import type { Me, Role } from '../api/types'

/**
 * What the console shows a role (D-SVPN-020). This only hides menus and buttons the role cannot use; it is never the
 * control. The Cloud API checks the tenant and the permission of every request (cloud-api: auth/AdminRole.java, which
 * this list mirrors).
 */
export type Permission =
  | 'devices:manage'
  | 'enrollment-codes:manage'
  | 'connections:manage'
  | 'audit:read'
  | 'console-users:read'
  | 'console-users:manage'
  | 'servers:manage'

const NETWORK: Permission[] = ['devices:manage', 'enrollment-codes:manage', 'connections:manage', 'servers:manage']

// Every role reads devices, enrollment-code records, connections and Local Servers.
const allowed: Record<Role, ReadonlySet<Permission>> = {
  OWNER: new Set<Permission>([...NETWORK, 'audit:read', 'console-users:read', 'console-users:manage']),
  ADMIN: new Set<Permission>([...NETWORK, 'audit:read', 'console-users:read']),
  AUDITOR: new Set<Permission>(['audit:read', 'console-users:read']),
  VIEWER: new Set<Permission>(),
}

export function can(me: Pick<Me, 'role'>, permission: Permission): boolean {
  // A role this console does not know gets nothing shown, as the API gives it nothing.
  return allowed[me.role]?.has(permission) ?? false
}

/** The roles, most rights first, as an owner picks from them. */
export const ROLES: Role[] = ['OWNER', 'ADMIN', 'AUDITOR', 'VIEWER']

export function roleLabel(role: Role): string {
  return { OWNER: 'Owner', ADMIN: 'Administrator', AUDITOR: 'Auditor', VIEWER: 'Viewer' }[role] ?? role
}

/** What a role may do, in one sentence. */
export function roleDescription(role: Role): string {
  return (
    {
      OWNER: 'Manages devices, Local Servers, enrollment codes and connections, reads the audit log, and adds and manages console users.',
      ADMIN: 'Manages devices, Local Servers, enrollment codes and connections, and reads the audit log. Cannot manage console users.',
      AUDITOR: 'Reads everything, including Local Servers, the audit log and the console users, and changes nothing.',
      VIEWER: 'Reads devices, Local Servers, enrollment codes and connections, and changes nothing. No audit log.',
    }[role] ?? 'A role this console does not know: nothing is shown.'
  )
}
