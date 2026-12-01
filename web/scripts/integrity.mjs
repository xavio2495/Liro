// After a build: write build/integrity.json, the SHA-256 of every file the site serves and one hash over the list.
// Someone who built the same commit gets the same root; a person checking a deployment can compare it with the
// hash published for that release. (The page itself is its own trust root: this is how that is made checkable.)
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const dir = process.argv[2] ?? 'build';
const out = 'integrity.json';

function walk(d) {
	return readdirSync(d, { withFileTypes: true }).flatMap((e) => {
		const p = join(d, e.name);
		return e.isDirectory() ? walk(p) : [p];
	});
}

const files = walk(dir)
	.map((p) => relative(dir, p).split(sep).join('/'))
	.filter((p) => p !== out)
	.sort();
const sha = (b) => createHash('sha256').update(b).digest('hex');
const entries = Object.fromEntries(files.map((f) => [f, sha(readFileSync(join(dir, f)))]));
const root = sha(files.map((f) => `${entries[f]}  ${f}\n`).join(''));
writeFileSync(join(dir, out), `${JSON.stringify({ root, files: entries }, null, 2)}\n`);
console.log(`integrity: ${files.length} files, root ${root}`);
