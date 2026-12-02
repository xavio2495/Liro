// The vendored PDF reader (Mozilla pdf.js, Apache-2.0) is code the page runs, so the two files that run are pinned here by
// SHA-384 and checked before they are loaded. The values are those of the files in static/pdfjs, which a test compares.
export const PDFJS_VERSION = '6.5.438';
export const PDFJS_DIR = '/pdfjs/';
export const PDFJS_PINS = {
	'pdf.min.mjs': 'sha384-6MTG6VynDVMfHzijur0VKc9BdrA6HaXHZd+pK6iGWh2acDj3CibR0CRwHizMoy1N',
	'pdf.worker.min.mjs': 'sha384-/+r9qqXFj/8aZJ0d2yiuf6sqAR9T1UyN6NdZoI8cMvzccicdUNx62wDS8JsPedce'
} as const;
