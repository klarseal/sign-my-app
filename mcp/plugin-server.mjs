import { readFileSync } from 'node:fs';
import { launchOptions } from './safety.mjs';
import { startServer } from './server.mjs';

try {
  // Installation configuration names the build folders that Always, discovery
  // and recipes may use; it never creates signing trust. An empty list still
  // allows Sign once on local files.
  const roots = JSON.parse(readFileSync(new URL('./output-roots.json', import.meta.url), 'utf8').replace(/^\uFEFF/u, ''));
  if (!Array.isArray(roots) || roots.length > 8 || roots.some(root => typeof root !== 'string')) throw new Error();
  startServer({ options: launchOptions(roots.flatMap(root => ['--allow-root', root])) });
} catch { process.stderr.write('The build output folder in mcp/output-roots.json is not valid. Choose the actual build folder during plugin setup, then start again.\n'); process.exitCode = 1; }
