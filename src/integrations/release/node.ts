import { readFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { CLI_VERSION } from '../../cli/nouns.ts';
import { releaseVersion } from '../../cli/queries.ts';

/**
 * The `.release` file a deploy writes at the root of a release (`scripts/deploy.sh`). The build bundles this module
 * into `dist/*.js`, so `../.release` is the release root; run from source, there is none.
 */
const readReleaseFile = (): string | undefined => {
  try {
    return readFileSync(new URL('../.release', import.meta.url), 'utf8');
  } catch {
    return undefined;
  }
};

/** What `--version` and the MCP serverInfo report (proposed D62). */
export const APP_VERSION: string = releaseVersion(CLI_VERSION, readReleaseFile());

/**
 * How to run this build's CLI, for sign-in hints (proposed D63): `node <dist>/cli.js` beside the running
 * `dist/index.js` or `dist/cli.js`, else the `gtasks` on PATH.
 */
export const cliCommand = (entry: string | undefined = process.argv[1]): string => {
  if (entry === undefined) return 'gtasks';
  const name = basename(entry);
  if (name !== 'index.js' && name !== 'cli.js') return 'gtasks';
  const cli = join(dirname(entry), 'cli.js');
  return /^[\w./-]+$/.test(cli) ? `node ${cli}` : `node '${cli.replaceAll("'", "'\\''")}'`;
};
