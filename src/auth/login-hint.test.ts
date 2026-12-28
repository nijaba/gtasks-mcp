import { describe, expect, test } from 'bun:test';
import { AccountName, DEFAULT_ACCOUNT } from './nouns.ts';
import { loginCommand, withLoginHint } from './queries.ts';

const CLI = 'node /srv/gtasks/current/dist/cli.js';
const tensormesh = AccountName('tensormesh');

describe('loginCommand (proposed D63)', () => {
  test('names a named Account', () => {
    expect(loginCommand(CLI, tensormesh)).toBe(`${CLI} --account tensormesh auth login --no-browser`);
  });
  test('leaves --account out for default', () => {
    expect(loginCommand(CLI, DEFAULT_ACCOUNT)).toBe(`${CLI} auth login --no-browser`);
  });
});

describe('withLoginHint (proposed D63)', () => {
  test('given a 401 for tensormesh, names the Account and the server CLI command', () => {
    const message = 'Unauthorized: Google Tasks API rejected credentials. Run `gtasks auth login` to re-authenticate.';
    expect(withLoginHint(message, tensormesh, CLI)).toBe(
      `Unauthorized: Google Tasks API rejected the credentials of account "tensormesh". Run \`${CLI} --account tensormesh auth login --no-browser\` to re-authenticate.`,
    );
  });
  test('rewrites a hint that already names the Account', () => {
    const message =
      'OAuth refresh token expired or revoked (invalid_grant). Run `gtasks auth login --account tensormesh` to re-authenticate.';
    expect(withLoginHint(message, tensormesh, CLI)).toContain(
      `\`${CLI} --account tensormesh auth login --no-browser\``,
    );
  });
  test('keeps another Account a hint names', () => {
    const message = 'Account "work" not found. Available: default. Run `gtasks auth login --account work` to add it.';
    expect(withLoginHint(message, DEFAULT_ACCOUNT, CLI)).toBe(
      `Account "work" not found. Available: default. Run \`${CLI} --account work auth login --no-browser\` to add it.`,
    );
  });
  test('is stable when applied twice', () => {
    const message = 'Unauthorized: Google Tasks API rejected credentials. Run `gtasks auth login` to re-authenticate.';
    const once = withLoginHint(message, tensormesh, CLI);
    expect(withLoginHint(once, DEFAULT_ACCOUNT, CLI)).toBe(once);
  });
  test('leaves other messages alone', () => {
    expect(withLoginHint('Task not found', tensormesh, CLI)).toBe('Task not found');
  });
});
