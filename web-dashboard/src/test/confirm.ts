import { screen, within } from '@testing-library/react'
import type { UserEvent } from '@testing-library/user-event'

/** Presses this button of the confirmation dialog that an action opened. */
export async function confirm(user: UserEvent, name: string | RegExp): Promise<void> {
  await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name }))
}
