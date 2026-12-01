// The site's pages, in one place. The top notch, the docs sidebar and the prev/next links all read these lists,
// so a new page is one line here and a route folder.
export interface NavLink {
	href: string;
	label: string;
	/** The one call-to-action entry in the notch. It is also the hero's primary button. Move the flag to switch it. */
	cta?: boolean;
	/** The hero's second button (a quieter one). */
	secondary?: boolean;
	/** Text of the hero button when this entry is the primary or secondary one. */
	heroLabel?: string;
}

export const nav: NavLink[] = [
	{ href: '/how-it-works/', label: 'How it works', secondary: true, heroLabel: 'How it works' },
	{ href: '/send/', label: 'Send', cta: true, heroLabel: 'Send a file' },
	{ href: '/rooms/', label: 'Rooms' },
	{ href: '/verify/', label: 'Advanced' },
	{ href: '/security/', label: 'Security' },
	{ href: '/limits/', label: 'Limits' },
	{ href: '/docs/', label: 'Docs' }
];

// Docs sections, in reading order.
export const docs: NavLink[] = [
	{ href: '/docs/', label: 'Overview' },
	{ href: '/docs/quickstart/', label: 'CLI quickstart' },
	{ href: '/docs/seal-open/', label: 'Seal and open' },
	{ href: '/docs/keyless-verify/', label: 'Keyless verification' }
];
