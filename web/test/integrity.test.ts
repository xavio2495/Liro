import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

const script = join(import.meta.dirname, '..', 'scripts', 'integrity.mjs');
const made: string[] = [];
const site = (files: Record<string, string>) => {
	const dir = mkdtempSync(join(tmpdir(), 'liro-integrity-'));
	made.push(dir);
	for (const [name, body] of Object.entries(files)) {
		mkdirSync(join(dir, name, '..'), { recursive: true });
		writeFileSync(join(dir, name), body);
	}
	return dir;
};
const run = (dir: string) => {
	execFileSync('node', [script, dir]);
	return JSON.parse(readFileSync(join(dir, 'integrity.json'), 'utf8')) as {
		root: string;
		files: Record<string, string>;
	};
};
afterEach(() => {
	for (const d of made.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe('integrity manifest', () => {
	it('the same files give the same root, in any creation order, and running it twice does not change it', () => {
		const a = run(site({ 'index.html': 'x', 'a/b.js': 'y' }));
		const dir = site({ 'a/b.js': 'y', 'index.html': 'x' });
		const b = run(dir);
		expect(b.root).toBe(a.root);
		expect(run(dir).root).toBe(a.root); // the manifest does not hash itself
		expect(Object.keys(a.files)).toEqual(['a/b.js', 'index.html']);
	});
	it('one changed byte, one renamed file or one extra file changes the root', () => {
		const base = run(site({ 'index.html': 'x', 'a.js': 'y' })).root;
		expect(run(site({ 'index.html': 'x', 'a.js': 'z' })).root).not.toBe(base);
		expect(run(site({ 'index.html': 'x', 'b.js': 'y' })).root).not.toBe(base);
		expect(run(site({ 'index.html': 'x', 'a.js': 'y', 'c.js': '' })).root).not.toBe(base);
	});
});
