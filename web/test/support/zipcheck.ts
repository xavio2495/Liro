import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/** Python's zipfile is an independent reader: it checks every CRC and returns each entry's SHA-256. */
export function inspect(zip: Uint8Array) {
	const dir = mkdtempSync(join(tmpdir(), 'liro-zip-'));
	try {
		const file = join(dir, 'a.zip');
		writeFileSync(file, zip);
		const py = `
import sys, json, zipfile, hashlib
z = zipfile.ZipFile(sys.argv[1])
bad = z.testzip()
print(json.dumps({"bad": bad, "entries": {i.filename: [hashlib.sha256(z.read(i)).hexdigest(), i.file_size, i.flag_bits] for i in z.infolist()}}))
`;
		const out = JSON.parse(execFileSync('python3', ['-I', '-c', py, file], { encoding: 'utf8' }));
		let unzipOk = true;
		try {
			execFileSync('unzip', ['-tq', file], { stdio: 'pipe' });
		} catch {
			unzipOk = false;
		}
		return { ...out, unzipOk } as {
			bad: string | null;
			entries: Record<string, [string, number, number]>;
			unzipOk: boolean;
		};
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
}
