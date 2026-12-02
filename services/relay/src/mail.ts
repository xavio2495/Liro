// Mail goes out through a Mailer. The only implementation shipped is the file mailer (writes one JSON file per mail): it
// makes the relay testable and lets an operator inspect what would be sent. A real transport needs a provider (approval
// first) and is added behind this same interface.
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { randomId } from "@liro/service-kit";

export interface Mail {
  to: string;
  replyTo?: string;
  subject: string;
  text: string;
}

export interface Mailer {
  send(m: Mail): Promise<void>;
}

export class FileMailer implements Mailer {
  constructor(
    private readonly dir: string,
    private readonly from: string,
  ) {}
  async send(m: Mail): Promise<void> {
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    await writeFile(
      join(this.dir, `${Date.now()}-${randomId()}.json`),
      JSON.stringify({ from: this.from, ...m }, null, 2),
      { mode: 0o600 },
    );
  }
}

/** Keeps mails in memory (tests). */
export class MemoryMailer implements Mailer {
  readonly sent: Mail[] = [];
  failNext = false;
  async send(m: Mail): Promise<void> {
    if (this.failNext) {
      this.failNext = false;
      throw new Error("mail transport down");
    }
    this.sent.push(m);
  }
}

// ---- fixed templates: nothing a sender types ever reaches a mail body ----

export const codeMail = (to: string, code: string): Mail => ({
  to,
  subject: "Your Liro verification code",
  text: `Your Liro verification code is ${code}.\n\nIt works for 10 minutes. If you did not ask for it, ignore this message; nothing happens.\n`,
});

export const shareMail = (
  to: string,
  senderEmail: string,
  link: string,
  abuseUrl: string,
): Mail => ({
  to,
  replyTo: senderEmail,
  subject: "A file was shared with you on Liro",
  text:
    `${senderEmail} shared a file with you using Liro.\n\n` +
    `Open it here:\n${link}\n\n` +
    `The file is protected by a password. The sender will give you the password separately; it is not in this message.\n` +
    `If you do not know ${senderEmail} or did not expect this, do not open the link. Report it: ${abuseUrl}\n`,
});

export const downloadMail = (to: string, count: number): Mail => ({
  to,
  subject:
    count === 1 ? "A file you shared was opened" : `A file you shared was opened ${count} times`,
  text: `A file you shared with Liro was opened ${count} time${count === 1 ? "" : "s"}.\nThis only says that someone with the link asked for it; it does not say who.\n`,
});

export const expiringMail = (to: string): Mail => ({
  to,
  subject: "A file you shared with Liro expires in 2 days",
  text: "A file you shared with Liro will expire in about 2 days. After that the link stops working.\n",
});

/** An alert for the operators (public facts only: the sender is a service of ours, not a user). */
export const alertMail = (
  to: string,
  a: {
    kind: string;
    severity: string;
    message: string;
    roomId?: string;
    seq?: number;
    block?: number;
  },
): Mail => ({
  to,
  subject: `[Liro ${a.severity}] ${a.kind}`,
  text: `${a.message}\n${a.roomId ? `\nRoom: ${a.roomId}` : ""}${a.block !== undefined ? `\nBlock: ${a.block}` : ""}${a.seq !== undefined ? `\nEvent number in the room: ${a.seq}` : ""}\n\nThis alert comes from a Liro service. It holds public chain data only.\n`,
});
