// Admission of anonymous (bare-key) signers into a public drop room: there is no account to rate-limit, so the work the
// client does is the control (SPEC-SERVICES §4, §2.7): a hashcash challenge from this sponsor, solved once per request.
// With 0 bits (development) nothing is asked. The per-client and per-day limits of the anchor queue apply on top.
import { ApiError, type ClientId, type Clock, Pow, requiredBits } from "@liro/service-kit";

export class AnonAdmission {
  private readonly pow: Pow;
  constructor(
    secret: Buffer,
    private readonly bits: number,
    private readonly clock: Clock,
  ) {
    this.pow = new Pow(secret);
  }

  get required(): boolean {
    return this.bits > 0;
  }
  get difficulty(): number {
    return requiredBits(this.bits, 0);
  }

  issue() {
    return this.pow.issue(this.difficulty, this.clock.now());
  }

  /** Gives back the challenge a body carried (the request did not end up queuing anything new). */
  release(body: unknown): void {
    const p = (body as { pow?: { challenge?: unknown } } | null)?.pow;
    if (p && typeof p.challenge === "string") this.pow.release(p.challenge.slice(0, 256));
  }

  /** Throws POW_REQUIRED unless the body carries a solved, unused challenge; spends it. */
  admit(body: Record<string, unknown>, _client: ClientId): void {
    if (this.bits === 0) return;
    const now = this.clock.now();
    this.pow.gc(now);
    const p = body.pow as Record<string, unknown> | undefined;
    const sol =
      p && typeof p === "object" && typeof p.challenge === "string" && typeof p.x === "string"
        ? { challenge: p.challenge.slice(0, 256), x: p.x.slice(0, 64) }
        : undefined;
    if (p !== undefined && sol === undefined) throw new ApiError("BAD_REQUEST", "pow is invalid");
    this.pow.consume(this.pow.check(sol, this.difficulty, now));
  }
}
