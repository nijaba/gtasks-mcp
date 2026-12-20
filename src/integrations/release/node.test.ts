import { describe, expect, test } from 'bun:test';
import { cliCommand } from './node.ts';

describe('cliCommand (proposed D63)', () => {
  test('runs the cli.js beside a deployed dist/index.js', () => {
    expect(cliCommand('/home/n/.local/share/gtasks-mcp/current/dist/index.js')).toBe(
      'node /home/n/.local/share/gtasks-mcp/current/dist/cli.js',
    );
  });
  test('quotes a path with spaces', () => {
    expect(cliCommand('/opt/my app/dist/index.js')).toBe("node '/opt/my app/dist/cli.js'");
  });
  test('falls back to gtasks when run from source or a bin link', () => {
    expect(cliCommand('/repo/src/index.ts')).toBe('gtasks');
    expect(cliCommand('/usr/local/bin/gtasks-mcp')).toBe('gtasks');
    expect(cliCommand(undefined)).toBe('gtasks');
  });
});
