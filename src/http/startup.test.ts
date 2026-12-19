import { describe, expect, it } from 'bun:test';
import { httpAccessStartup } from './verbs.ts';

describe('httpAccessStartup (D54)', () => {
  it('starts gated with a policy, open only with --no-auth, and refuses neither or both', () => {
    expect(httpAccessStartup(true, false)).toEqual({ ok: true, value: 'gated' });
    expect(httpAccessStartup(false, true)).toEqual({ ok: true, value: 'open' });
    expect(httpAccessStartup(false, false).ok).toBe(false);
    expect(httpAccessStartup(true, true)).toEqual({
      ok: false,
      error: '--no-auth was given but an access policy exists: remove one of them',
    });
  });
});
