// Applies the saved theme before first paint, so there is no flash of the wrong palette.
try {
	var t = localStorage.getItem('theme');
	if (t === 'dark' || t === 'light') document.documentElement.dataset.theme = t;
} catch (e) {}
