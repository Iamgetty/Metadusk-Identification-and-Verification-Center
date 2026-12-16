const json = value => JSON.stringify(value);

async function hashBytes(prefix, ...parts) {
  const size = parts.reduce((total, part) => total + part.length, 1);
  const input = new Uint8Array(size);
  input[0] = prefix;
  let offset = 1;
  for (const part of parts) { input.set(part, offset); offset += part.length; }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', input));
}
const toHex = bytes => [...bytes].map(value => value.toString(16).padStart(2, '0')).join('');
const fromHex = value => {
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) throw new Error('MERKLE_HASH_INVALID');
  return Uint8Array.from(value.match(/.{2}/g), pair => Number.parseInt(pair, 16));
};
async function merkleLeafHash(leaf) {
  return hashBytes(0, new TextEncoder().encode(json([
    1, leaf.tenantId, leaf.receiptId, leaf.sequence, leaf.digest, leaf.createdAt,
  ])));
}
async function merkleNodeHash(left, right) { return hashBytes(1, left, right); }
function largestPowerOfTwoLessThan(value) {
  let power = 1;
  while (power * 2 < value) power *= 2;
  return power;
}
async function merkleRoot(leaves) {
  if (!Array.isArray(leaves) || leaves.length === 0) throw new Error('MERKLE_TREE_EMPTY');
  if (leaves.length === 1) return merkleLeafHash(leaves[0]);
  const split = largestPowerOfTwoLessThan(leaves.length);
  return merkleNodeHash(await merkleRoot(leaves.slice(0, split)),
    await merkleRoot(leaves.slice(split)));
}
async function merkleInclusionPath(leaves, index) {
  if (!Number.isInteger(index) || index < 0 || index >= leaves.length) throw new Error('MERKLE_INDEX_INVALID');
  if (leaves.length === 1) return [];
  const split = largestPowerOfTwoLessThan(leaves.length);
  if (index < split) {
    const path = await merkleInclusionPath(leaves.slice(0, split), index);
    path.push(toHex(await merkleRoot(leaves.slice(split))));
    return path;
  }
  const path = await merkleInclusionPath(leaves.slice(split), index - split);
  path.push(toHex(await merkleRoot(leaves.slice(0, split))));
  return path;
}
async function merkleConsistencyPath(oldSize, leaves, complete = true) {
  const newSize = leaves.length;
  if (!Number.isInteger(oldSize) || oldSize < 1 || oldSize > newSize) throw new Error('MERKLE_CONSISTENCY_SIZE_INVALID');
  if (oldSize === newSize) return complete ? [] : [toHex(await merkleRoot(leaves))];
  const split = largestPowerOfTwoLessThan(newSize);
  if (oldSize <= split) {
    const path = await merkleConsistencyPath(oldSize, leaves.slice(0, split), complete);
    path.push(toHex(await merkleRoot(leaves.slice(split))));
    return path;
  }
  const path = await merkleConsistencyPath(oldSize - split, leaves.slice(split), false);
  path.push(toHex(await merkleRoot(leaves.slice(0, split))));
  return path;
}

export { toHex, merkleRoot, merkleInclusionPath, merkleConsistencyPath };
