import { basename, dirname, join } from 'node:path';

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
