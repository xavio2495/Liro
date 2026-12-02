// Fetches a vendored file, checks its SHA-384 against the pin and only then lets it be imported. The import that follows asks
// the same address again (from the browser's cache): a server able to answer the two requests differently could equally
// serve this app's own script differently, so this guards against a wrong, damaged or half-updated deployment, not that.
export async function sha384Of(bytes: Uint8Array): Promise<string> {
	const d = new Uint8Array(await crypto.subtle.digest('SHA-384', bytes as BufferSource));
	let s = '';
	for (const b of d) s += String.fromCharCode(b);
	return `sha384-${btoa(s)}`;
}

export async function fetchPinned(
	fetchFn: (url: string, init?: RequestInit) => Promise<Response>,
	url: string,
	pin: string
): Promise<void> {
	const res = await fetchFn(url, { cache: 'force-cache', credentials: 'omit' });
	if (!res.ok) throw new Error(`could not load ${url}`);
	const got = await sha384Of(new Uint8Array(await res.arrayBuffer()));
	if (got !== pin) throw new Error(`${url} is not the file this page was built with`);
}
