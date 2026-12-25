import { createContext, useContext, type ReactNode } from 'react'
import { devices as devicesApi } from '../api/client'
import type { Device } from '../api/types'
import { useApi, type Result } from './useApi'

/** A device that has just enrolled shows up without a reload. */
export const DEVICES_REFRESH_MS = 15_000

const DevicesContext = createContext<Result<Device[]> | null>(null)

/**
 * The organization's devices, loaded once for the whole signed-in console: the menu counts the ones waiting, the search
 * finds them, and every page names devices from the same list. A page that changes a device calls reload().
 */
export function DevicesProvider({ children }: { children: ReactNode }) {
  return <DevicesContext.Provider value={useApi(devicesApi.list, DEVICES_REFRESH_MS)}>{children}</DevicesContext.Provider>
}

export function useDevices(): Result<Device[]> {
  const ctx = useContext(DevicesContext)
  if (!ctx) throw new Error('useDevices must be used inside DevicesProvider')
  return ctx
}
