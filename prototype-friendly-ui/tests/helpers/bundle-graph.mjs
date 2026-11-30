/**
 * Walk a Rollup/Vite build output's static import graph starting from all entry chunks.
 *
 * Follows only static `chunk.imports` (transitively) — never `dynamicImports` — and
 * returns every reachable chunk filename and every bundled module ID inside them.
 * This catches eager dependencies even if they are hidden behind an arbitrary helper
 * chunk name several hops from the entry.
 *
 * @param {Array<{ type: string, fileName: string, isEntry?: boolean, imports?: string[], dynamicImports?: string[], modules?: Record<string, unknown> }>} outputItems
 */
export function analyzeStaticBundleGraph(outputItems) {
  const chunksByFile = new Map();
  for (const item of outputItems) {
    if (item && item.type === "chunk") {
      chunksByFile.set(item.fileName, item);
    }
  }

  const entryFiles = [...chunksByFile.values()]
    .filter((chunk) => chunk.isEntry)
    .map((chunk) => chunk.fileName);

  const staticChunks = new Set();
  const queue = [...entryFiles];
  while (queue.length) {
    const fileName = queue.shift();
    if (!fileName || staticChunks.has(fileName)) continue;
    staticChunks.add(fileName);
    const chunk = chunksByFile.get(fileName);
    if (!chunk) continue;
    for (const imported of chunk.imports || []) {
      if (!staticChunks.has(imported)) queue.push(imported);
    }
  }

  const staticModules = new Set();
  for (const fileName of staticChunks) {
    const chunk = chunksByFile.get(fileName);
    for (const modId of Object.keys(chunk?.modules || {})) {
      staticModules.add(modId);
    }
  }

  const lazyChunks = new Set();
  const lazyModules = new Set();
  for (const [fileName, chunk] of chunksByFile.entries()) {
    if (staticChunks.has(fileName)) continue;
    lazyChunks.add(fileName);
    for (const modId of Object.keys(chunk.modules || {})) {
      lazyModules.add(modId);
    }
  }

  return {
    entryFiles,
    staticChunks: [...staticChunks],
    staticModules: [...staticModules],
    lazyChunks: [...lazyChunks],
    lazyModules: [...lazyModules],
  };
}
