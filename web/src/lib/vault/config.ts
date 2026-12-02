// Where this build's passkey vault lives. Unset (the default) means the page offers no vault; a value that is not an exact
// origin the page can trust is treated as unset, never guessed at.
import { vaultOriginOk } from './client.ts';

export function vaultOrigin(
	value: string | undefined = (import.meta.env as Record<string, string | undefined>)
		.VITE_LIRO_VAULT_ORIGIN
): string | null {
	return value && vaultOriginOk(value) ? value : null;
}
