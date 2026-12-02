import { describe, expect, it } from 'vitest';
import { sendErrors } from '../src/lib/copy/strings.ts';
import { SendFlow } from '../src/lib/send/flow.ts';

const flow = () => new SendFlow({} as never);
const file = (name: string) => ({ name, size: 1 });
const names = (f: SendFlow) => f.state.files.map((x) => x.name);

describe('a file name is checked when the file is chosen', () => {
	it('puts a name with its accents taken apart together', () => {
		const f = flow();
		f.addFiles([file('résumé.pdf'.normalize('NFD'))]);
		expect(names(f)).toEqual(['résumé.pdf'.normalize('NFC')]);
		expect(f.state.fileError).toBeNull();
	});

	it('refuses a name that shows back to front, writing the character out, and adds nothing', () => {
		const f = flow();
		f.addFiles([file('kept.txt')]);
		f.addFiles([file('other.txt'), file(`photo${String.fromCodePoint(0x202e)}gpj.exe`)]);
		expect(names(f)).toEqual(['kept.txt']);
		expect(f.state.fileError).toBe(sendErrors.badName('photo⟨U+202E⟩gpj.exe'));
		f.addFiles([file('other.txt')]);
		expect(names(f)).toEqual(['kept.txt', 'other.txt']);
		expect(f.state.fileError).toBeNull();
	});

	it('refuses a second file that looks like it has the same name', () => {
		const f = flow();
		f.addFiles([file('a b.txt')]);
		const twin = `a${String.fromCodePoint(0xa0)}b.txt`;
		f.addFiles([file(twin)]);
		expect(names(f)).toEqual(['a b.txt']);
		expect(f.state.fileError).toBe(sendErrors.sameName(twin));
	});
});
