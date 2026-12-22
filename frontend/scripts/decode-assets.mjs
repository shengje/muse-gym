// Binary assets (PNG icons) are stored as .b64 text so the repo can be
// pushed through text-only tooling; decode them before the Vite build.
import { readdirSync, readFileSync, writeFileSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
const pub = join(dirname(fileURLToPath(import.meta.url)), '..', 'public');
function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p);
    else if (name.endsWith('.b64')) {
      writeFileSync(p.slice(0, -4), Buffer.from(readFileSync(p, 'utf8').trim(), 'base64'));
    }
  }
}
walk(pub);
