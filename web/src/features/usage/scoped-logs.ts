const MAX_BATCH_LIMIT = 200

export async function collectPagesUpTo<T>(
  maxItems: number,
  fetchBatch: (limit: number, offset: number) => Promise<{ items: T[]; total?: number }>,
): Promise<{ items: T[]; total: number }> {
  const collected: T[] = []
  let total = 0
  let nextOffset = 0
  while (collected.length < maxItems) {
    const batchLimit = Math.min(MAX_BATCH_LIMIT, maxItems - collected.length)
    const batch = await fetchBatch(batchLimit, nextOffset)
    if (batch.total !== undefined) total = batch.total
    collected.push(...batch.items)
    if (
      batch.items.length < batchLimit ||
      (batch.total !== undefined && collected.length >= batch.total)
    ) {
      break
    }
    nextOffset += batch.items.length
  }
  return { items: collected, total }
}

export function mergeScopedRecords<T>(
  batches: ReadonlyArray<ReadonlyArray<T>>,
  getId: (item: T) => string,
  getTimestamp: (item: T) => number,
): T[] {
  const seen = new Set<string>()
  const merged: T[] = []
  for (const batch of batches) {
    for (const item of batch) {
      const id = getId(item)
      if (seen.has(id)) continue
      seen.add(id)
      merged.push(item)
    }
  }
  merged.sort((a, b) => {
    const diff = getTimestamp(b) - getTimestamp(a)
    return diff !== 0 ? diff : getId(b).localeCompare(getId(a))
  })
  return merged
}
