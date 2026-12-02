// Environment-only configuration helpers shared by the services. A bad or contradictory value stops the process (never a
// silent default for a security setting). Every secret also has a <NAME>_FILE form for Docker secrets.
import { readFileSync } from "node:fs";

export class ConfigError extends Error {
  constructor(message: string) {
    super(`config: ${message}`);
    this.name = "ConfigError";
  }
}

export type Env = Record<string, string | undefined>;

export function read(env: Env, name: string): string | undefined {
  const file = env[`${name}_FILE`];
  if (file !== undefined && env[name] !== undefined)
    throw new ConfigError(`${name} and ${name}_FILE are both set`);
  if (file !== undefined) {
    try {
      return readFileSync(file, "utf8").trim();
    } catch {
      throw new ConfigError(`${name}_FILE is not readable`);
    }
  }
  return env[name];
}

export function int(env: Env, name: string, def: number, min: number, max: number): number {
  const raw = read(env, name);
  if (raw === undefined || raw === "") return def;
  if (!/^\d+$/.test(raw)) throw new ConfigError(`${name} must be a whole number`);
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < min || n > max)
    throw new ConfigError(`${name} must be in ${min}..${max}`);
  return n;
}

export function bool(env: Env, name: string, def: boolean): boolean {
  const raw = read(env, name);
  if (raw === undefined || raw === "") return def;
  if (raw === "true") return true;
  if (raw === "false") return false;
  throw new ConfigError(`${name} must be "true" or "false"`);
}

export function list(env: Env, name: string): string[] {
  const raw = read(env, name);
  return raw
    ? raw
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : [];
}

export function origin(value: string, name: string): string {
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    throw new ConfigError(`${name} has an invalid URL`);
  }
  if (u.protocol !== "https:" && u.protocol !== "http:")
    throw new ConfigError(`${name} must be http(s)`);
  if (u.pathname !== "/" || u.search || u.hash || u.username || u.password) {
    throw new ConfigError(`${name} must be an origin only (no path, query or credentials)`);
  }
  return u.origin;
}
