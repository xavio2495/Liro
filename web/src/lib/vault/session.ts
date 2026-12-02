// The vault window this tab has open, if any. Memory only: closing the tab or the vault window ends it.
import type { VaultClient } from './client.ts';

let current: VaultClient | null = null;

export const getVault = (): VaultClient | null => current;
export function setVault(v: VaultClient | null): void {
	if (current && current !== v) current.close();
	current = v;
}
