// Opens (or reuses) the vault window from a click. The window is opened synchronously inside the click, or a browser blocks it.
import { connectVault, type VaultClient, VaultClientError, type VaultWindow } from './client.ts';
import { getVault, setVault } from './session.ts';

export function openVaultWindow(origin: string): Promise<VaultClient> {
	const have = getVault();
	if (have) return Promise.resolve(have);
	return connectVault(origin, {
		openWindow: (url) =>
			// no `noopener`: the vault answers the window that opened it
			window.open(url, 'liro-vault', 'popup,width=480,height=720') as VaultWindow | null,
		target: window
	}).then((c) => {
		setVault(c);
		return c;
	});
}

/** A closed vault window is forgotten, so the next click opens a new one. */
export function forgetIfClosed(e: unknown): void {
	if (e instanceof VaultClientError && (e.code === 'CLOSED' || e.code === 'TIMEOUT'))
		setVault(null);
}
