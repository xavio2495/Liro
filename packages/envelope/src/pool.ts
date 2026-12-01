/**
 * `fn` over `items` with at most `limit` in flight; results keep the order of `items`. The first rejection stops
 * new work from being scheduled and rejects the whole call (work already in flight is left to finish).
 */
export async function mapLimit<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const out = new Array<R>(items.length);
  const workers = Math.max(1, Math.min(Math.floor(limit) || 1, 32, items.length));
  let next = 0;
  let failed = false;
  await Promise.all(
    Array.from({ length: workers }, async () => {
      while (!failed && next < items.length) {
        const i = next++;
        try {
          out[i] = await fn(items[i] as T, i);
        } catch (e) {
          failed = true;
          throw e;
        }
      }
    }),
  );
  return out;
}
