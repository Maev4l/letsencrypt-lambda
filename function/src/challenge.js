// Dependency-free (no AWS imports) so it can be unit-tested with `node --test`.

// Collects the DNS-01 values of one certificate order and writes them through
// `writeRecord(name, values)`.
//
// WHY: an apex name and its wildcard are both validated through the same
// `_acme-challenge.<apex>` TXT record, and acme-client runs all challenges of an
// order concurrently. Writing each value on its own would overwrite the other one
// and fail its validation, so every write carries all the values known so far.
export const createChallengeRecorder = (writeRecord) => {
  const valuesByName = new Map();
  let queue = Promise.resolve();

  return async (name, value) => {
    const values = [...(valuesByName.get(name) ?? []), value];
    valuesByName.set(name, values);

    // One write at a time: concurrent writes could land out of order and leave the
    // record with the shorter list.
    const write = queue.then(() => writeRecord(name, values));
    // A failure belongs to its own challenge only; it must not block the next writes.
    queue = write.catch(() => {});
    await write;

    // Let's Encrypt may cache the record once it validates the first value. Hold every
    // challenge until all pending writes are done so it never caches a partial record.
    let drained;
    do {
      drained = queue;
      await drained;
    } while (drained !== queue);
  };
};
