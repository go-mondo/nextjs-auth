import { readFile, writeFile } from 'node:fs/promises';

const directive = "'use client';";
const files = ['dist/hooks.js', 'dist/hooks.cjs'];

for (const file of files) {
  const source = await readFile(file, 'utf8');

  if (source.startsWith(directive) || source.startsWith('"use client";')) {
    continue;
  }

  await writeFile(file, `${directive}\n${source}`);

  const mapFile = `${file}.map`;
  try {
    const map = JSON.parse(await readFile(mapFile, 'utf8'));
    if (typeof map.mappings === 'string') {
      map.mappings = `;${map.mappings}`;
      await writeFile(mapFile, JSON.stringify(map));
    }
  } catch {
    // Ignore when no sourcemap is emitted.
  }
}
