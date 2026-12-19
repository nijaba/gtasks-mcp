import { afterEach, describe, expect, it } from 'bun:test';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AuthenticateRequest } from '../access/ports.ts';
import { authenticateTailscale, parseAccessPolicy } from '../access/verbs.ts';
import { createGTasksMock } from '../integrations/gtasks/mock.ts';
import { type RunningHttpMcpServer, startStreamableHttpServer } from '../integrations/mcp/http.ts';
import { signJwt, startMockIssuer } from '../integrations/oauth-resource/mock.ts';
import { createOAuthBearerProvider } from '../integrations/oauth-resource/provider.ts';
import { ok } from '../shared/types.ts';
import { createAccessGate } from './http-access.ts';
import { createMcpService } from './mcp-service.ts';

const running: RunningHttpMcpServer[] = [];
const dirs: string[] = [];
afterEach(async () => {
  for (const server of running.splice(0)) await server.close();
  for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

const POLICY = parseAccessPolicy(
  JSON.stringify({
    providers: { tailscale: true },
    principals: [
      { provider: 'tailscale', subject: 'nick@github', accounts: { default: 'read-write', work: 'read-only' } },
      { provider: 'tailscale', subject: 'kid@github', accounts: { family: 'read-write' } },
      { provider: 'oauth', subject: 'user-42', accounts: { work: 'read-write' } },
      { provider: 'oauth', subject: 'kid@example.com', accounts: { family: 'read-write' } },
    ],
  }),
  (name) => /^[a-z0-9][a-z0-9_-]{0,31}$/.test(name),
);

type Reply = { readonly status: number; readonly headers: http.IncomingHttpHeaders; readonly body: string };

const post = (socketPath: string, headers: Record<string, string>, body: unknown): Promise<Reply> =>
  new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath,
        method: 'POST',
        path: '/mcp',
        headers: {
          Host: 'box.example.ts.net:8443',
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          ...headers,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }),
        );
      },
    );
    req.on('error', reject);
    req.end(JSON.stringify(body));
  });

const call = (name: string, args: Record<string, unknown>) => ({
  jsonrpc: '2.0',
  id: 1,
  method: 'tools/call',
  params: { name, arguments: args },
});

const startGated = async (providers: readonly AuthenticateRequest[]) => {
  if (!POLICY.ok) throw new Error(POLICY.error.message);
  const mocks = { default: createGTasksMock(), work: createGTasksMock(), family: createGTasksMock() };
  const audit: string[] = [];
  const authorize = createAccessGate({
    policy: POLICY.value,
    providers,
    serviceFor: (account, opts) =>
      createMcpService({
        gtasks: account === 'work' ? mocks.work : account === 'family' ? mocks.family : mocks.default,
        ...(opts.readOnly ? { readOnly: true } : {}),
        ...(opts.accounts !== undefined ? { accounts: opts.accounts } : {}),
        ...(opts.selfAccount !== undefined ? { selfAccount: opts.selfAccount } : {}),
      }),
    storedAccounts: async () => ok(['default', 'family', 'work']),
    serverReadOnly: false,
    audit: (line) => audit.push(line),
    now: () => new Date('2026-12-19T06:00:00.000Z'),
  });
  const dir = await mkdtemp(join(tmpdir(), 'gtasks-sock-'));
  dirs.push(dir);
  const socketPath = join(dir, 'run', 'mcp.sock');
  const server = await startStreamableHttpServer({
    service: createMcpService({ gtasks: mocks.default }),
    socketPath,
    authorize,
    allowedHosts: ['box.example.ts.net:8443'],
  });
  running.push(server);
  return { socketPath, audit, mocks };
};

const nick = { 'Tailscale-User-Login': 'nick@github', 'Tailscale-User-Name': 'Nick' };

describe('HTTP access gate over the unix socket (D47, D48, D49, D51)', () => {
  it('creates the socket in a 0700 folder, mode 0600', async () => {
    const { socketPath } = await startGated([async (r) => authenticateTailscale(r)]);
    expect((await stat(join(socketPath, '..'))).mode & 0o777).toBe(0o700);
    expect((await stat(socketPath)).mode & 0o777).toBe(0o600);
  });

  it('refuses a request with no identity (401) and an unmapped one (403)', async () => {
    const { socketPath } = await startGated([async (r) => authenticateTailscale(r)]);
    const anonymous = await post(socketPath, {}, call('accounts_list', {}));
    expect(anonymous.status).toBe(401);
    const stranger = await post(socketPath, { 'Tailscale-User-Login': 'hugo@github' }, call('accounts_list', {}));
    expect(stranger.status).toBe(403);
    expect(stranger.body).toBe('Forbidden: tailscale user hugo@github has no access to this server');
  });

  it('lists only the caller own accounts and keeps each at its mode', async () => {
    const { socketPath, audit } = await startGated([async (r) => authenticateTailscale(r)]);
    const listed = await post(socketPath, nick, call('accounts_list', {}));
    expect(listed.status).toBe(200);
    expect(listed.body).toContain('default');
    expect(listed.body).toContain('work');
    expect(listed.body).not.toContain('family');

    const wrote = await post(socketPath, nick, call('tasklists_create', { title: 'From Nick' }));
    expect(wrote.body).not.toContain('"isError":true');

    const readOnlyWork = await post(socketPath, nick, call('tasklists_create', { title: 'X', account: 'work' }));
    expect(readOnlyWork.body).toContain('"isError":true');

    const notMine = await post(socketPath, nick, call('tasklists_list', { account: 'family' }));
    expect(notMine.body).toContain('Account \\"family\\" is not available to you. Yours: default, work');

    expect(audit).toContain(
      'audit at=2026-12-19T06:00:00.000Z provider=tailscale subject="nick@github" tool="tasklists_list" account="family" mode=none outcome=refused',
    );
    expect(
      audit.some((line) => line.includes('tool="tasklists_create" account="work" mode=read-only outcome=error')),
    ).toBe(true);
  });

  it('acts as the caller default account when a call names none', async () => {
    const { socketPath, mocks } = await startGated([async (r) => authenticateTailscale(r)]);
    const kid = { 'Tailscale-User-Login': 'kid@github' };
    const created = await post(socketPath, kid, call('tasklists_create', { title: 'Kid list' }));
    expect(created.body).not.toContain('"isError":true');
    const familyLists = await mocks.family.listTaskLists({ maxResults: 100 });
    const defaultLists = await mocks.default.listTaskLists({ maxResults: 100 });
    expect(familyLists.ok && familyLists.value.items.some((l) => l.title === 'Kid list')).toBe(true);
    expect(defaultLists.ok && defaultLists.value.items.some((l) => l.title === 'Kid list')).toBe(false);
  });
});

describe('Two Auth Providers behind one gate (D47, D48, D50)', () => {
  it('serves a Tailscale user and an OAuth user each with their own accounts, and refuses a bad token', async () => {
    const issuer = await startMockIssuer();
    try {
      const resource = 'https://box.example.ts.net:8443/mcp';
      const oauth = createOAuthBearerProvider({
        config: { issuer: issuer.issuer, resource, subjectClaim: 'sub' },
        now: () => new Date('2026-12-19T06:00:00.000Z'),
      });
      const { socketPath, audit, mocks } = await startGated([async (r) => authenticateTailscale(r), oauth]);
      const iat = Math.floor(Date.parse('2026-12-19T06:00:00.000Z') / 1000);
      const token = signJwt(issuer.rsa, { iss: issuer.issuer, aud: resource, sub: 'user-42', iat, exp: iat + 600 });

      const viaOAuth = await post(
        socketPath,
        { Authorization: `Bearer ${token}` },
        call('tasklists_create', { title: 'OAuth list' }),
      );
      expect(viaOAuth.body).not.toContain('"isError":true');
      const work = await mocks.work.listTaskLists({ maxResults: 100 });
      expect(work.ok && work.value.items.some((l) => l.title === 'OAuth list')).toBe(true);
      expect(audit.at(-1)).toContain('provider=oauth subject="user-42" tool="tasklists_create" account="work"');

      const viaTailscale = await post(socketPath, nick, call('accounts_list', {}));
      expect(viaTailscale.status).toBe(200);

      const forged = await post(socketPath, { Authorization: `Bearer ${token}x` }, call('accounts_list', {}));
      expect(forged.status).toBe(401);
      expect(forged.body).not.toContain(token);
    } finally {
      await issuer.close();
    }
  });
});

describe('Two OAuth issuers side by side, callers named by email (D52, D53)', () => {
  it('sends each token to the issuer it names', async () => {
    const google = await startMockIssuer();
    const tsidp = await startMockIssuer();
    try {
      const resource = 'https://box.example.ts.net:8443/mcp';
      const now = (): Date => new Date('2026-12-19T06:00:00.000Z');
      const providers = [google, tsidp].map((issuer) =>
        createOAuthBearerProvider({
          config: { issuer: issuer.issuer, resource, audiences: ['google-client-id'], subjectClaim: 'email' },
          now,
        }),
      );
      const { socketPath, mocks } = await startGated(providers);
      const iat = Math.floor(now().getTime() / 1000);
      const fromTsidp = signJwt(tsidp.ec, {
        iss: tsidp.issuer,
        aud: resource,
        email: 'kid@example.com',
        email_verified: true,
        iat,
        exp: iat + 600,
      });
      const created = await post(
        socketPath,
        { Authorization: `Bearer ${fromTsidp}` },
        call('tasklists_create', { title: 'tsidp list' }),
      );
      expect(created.body).not.toContain('"isError":true');
      const family = await mocks.family.listTaskLists({ maxResults: 100 });
      expect(family.ok && family.value.items.some((l) => l.title === 'tsidp list')).toBe(true);

      const fromGoogle = signJwt(google.rsa, {
        iss: google.issuer,
        aud: 'google-client-id',
        email: 'kid@example.com',
        email_verified: false,
        iat,
        exp: iat + 600,
      });
      const unverified = await post(socketPath, { Authorization: `Bearer ${fromGoogle}` }, call('accounts_list', {}));
      expect(unverified.status).toBe(401);
    } finally {
      await google.close();
      await tsidp.close();
    }
  });
});
