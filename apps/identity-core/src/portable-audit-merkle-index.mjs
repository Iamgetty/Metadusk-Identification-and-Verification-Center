const encoder = new TextEncoder();
const HEX = /^[a-f0-9]{64}$/;

function toHex(bytes) {
  return [...bytes].map(value => value.toString(16).padStart(2, '0')).join('');
}
function fromHex(value) {
  if (typeof value !== 'string' || !HEX.test(value)) throw new Error('MERKLE_NODE_INVALID');
  return Uint8Array.from(value.match(/.{2}/g), pair => Number.parseInt(pair, 16));
}
async function hashBytes(subtle, prefix, ...parts) {
  const size = parts.reduce((total, part) => total + part.length, 1);
  const input = new Uint8Array(size);
  input[0] = prefix;
  let offset = 1;
  for (const part of parts) { input.set(part, offset); offset += part.length; }
  try { return new Uint8Array(await subtle.digest('SHA-256', input)); }
  finally { input.fill(0); }
}
async function hashLeaf(subtle, leaf) {
  return hashBytes(subtle, 0, encoder.encode(JSON.stringify([
    1, leaf.tenantId, leaf.receiptId, leaf.sequence, leaf.digest, leaf.createdAt,
  ])));
}
async function hashNode(subtle, left, right) {
  return hashBytes(subtle, 1, left, right);
}
function largestPowerOfTwoLessThan(value) {
  let power = 1;
  while (power * 2 < value) power *= 2;
  return power;
}
function isPowerOfTwo(value) { return value > 0 && Number.isInteger(Math.log2(value)); }

export function createPortableAuditMerkleIndex({
  readNode,
  writeNodes,
  readSize,
  subtle = globalThis.crypto?.subtle,
}) {
  if (typeof readNode !== 'function' || typeof writeNodes !== 'function' ||
      typeof readSize !== 'function' || !subtle ||
      typeof subtle.digest !== 'function') {
    throw new TypeError('Portable audit Merkle index storage and Web Crypto are required.');
  }

  async function subtreeRoot(start, count) {
    if (!Number.isSafeInteger(start) || start < 0 ||
        !Number.isSafeInteger(count) || count < 1) throw new Error('MERKLE_RANGE_INVALID');
    if (isPowerOfTwo(count)) {
      const level = Math.log2(count);
      const value = await readNode(level, start / count);
      if (!value) throw new Error('MERKLE_NODE_MISSING');
      return fromHex(value);
    }
    const split = largestPowerOfTwoLessThan(count);
    const left = await subtreeRoot(start, split);
    const right = await subtreeRoot(start + split, count - split);
    try { return await hashNode(subtle, left, right); }
    finally { left.fill(0); right.fill(0); }
  }

  async function append(leaf) {
    const currentSize = await readSize();
    if (!Number.isSafeInteger(currentSize) || currentSize < 0 || currentSize >= Number.MAX_SAFE_INTEGER ||
        !leaf || leaf.version !== 1 || !Number.isSafeInteger(leaf.sequence) || leaf.sequence !== currentSize + 1 ||
        typeof leaf.tenantId !== 'string' || typeof leaf.receiptId !== 'string' ||
        !HEX.test(leaf.digest ?? '') || !Number.isSafeInteger(leaf.createdAt) || leaf.createdAt < 1) {
      throw new Error('MERKLE_APPEND_INVALID');
    }
    let hash = await hashLeaf(subtle, leaf);
    let level = 0;
    let index = currentSize;
    const nodes = [{ level, index, hash: toHex(hash) }];
    try {
      while ((index & 1) === 1) {
        const siblingHex = await readNode(level, index - 1);
        if (!siblingHex) throw new Error('MERKLE_NODE_MISSING');
        const sibling = fromHex(siblingHex);
        const parent = await hashNode(subtle, sibling, hash);
        sibling.fill(0);
        hash.fill(0);
        hash = parent;
        index = Math.floor(index / 2);
        level += 1;
        nodes.push({ level, index, hash: toHex(hash) });
      }
      await writeNodes(nodes, currentSize + 1);
      const root = await subtreeRoot(0, currentSize + 1);
      try { return Object.freeze({ treeSize: currentSize + 1, rootHash: toHex(root) }); }
      finally { root.fill(0); }
    } finally { hash.fill(0); }
  }

  async function root(treeSize) {
    const current = await readSize();
    if (!Number.isSafeInteger(treeSize) || treeSize < 1 || treeSize > current) {
      throw new Error('MERKLE_TREE_SIZE_INVALID');
    }
    const value = await subtreeRoot(0, treeSize);
    try { return toHex(value); }
    finally { value.fill(0); }
  }

  async function inclusionPath(treeSize, leafIndex) {
    const current = await readSize();
    if (!Number.isSafeInteger(treeSize) || treeSize < 1 || treeSize > current ||
        !Number.isSafeInteger(leafIndex) || leafIndex < 0 || leafIndex >= treeSize) {
      throw new Error('MERKLE_INDEX_INVALID');
    }
    async function build(start, count, index) {
      if (count === 1) return [];
      const split = largestPowerOfTwoLessThan(count);
      if (index < split) {
        const path = await build(start, split, index);
        const sibling = await subtreeRoot(start + split, count - split);
        path.push(toHex(sibling));
        sibling.fill(0);
        return path;
      }
      const path = await build(start + split, count - split, index - split);
      const sibling = await subtreeRoot(start, split);
      path.push(toHex(sibling));
      sibling.fill(0);
      return path;
    }
    return build(0, treeSize, leafIndex);
  }

  async function consistencyPath(oldSize, newSize) {
    const current = await readSize();
    if (!Number.isSafeInteger(oldSize) || oldSize < 1 ||
        !Number.isSafeInteger(newSize) || newSize < oldSize || newSize > current) {
      throw new Error('MERKLE_CONSISTENCY_SIZE_INVALID');
    }
    async function build(start, oldCount, newCount, complete = true) {
      if (oldCount === newCount) {
        if (complete) return [];
        const subtree = await subtreeRoot(start, newCount);
        try { return [toHex(subtree)]; }
        finally { subtree.fill(0); }
      }
      const split = largestPowerOfTwoLessThan(newCount);
      if (oldCount <= split) {
        const path = await build(start, oldCount, split, complete);
        const sibling = await subtreeRoot(start + split, newCount - split);
        path.push(toHex(sibling));
        sibling.fill(0);
        return path;
      }
      const path = await build(start + split, oldCount - split, newCount - split, false);
      const sibling = await subtreeRoot(start, split);
      path.push(toHex(sibling));
      sibling.fill(0);
      return path;
    }
    return build(0, oldSize, newSize, true);
  }

  return Object.freeze({
    append,
    root,
    inclusionPath,
    consistencyPath,
    size: readSize,
  });
}
