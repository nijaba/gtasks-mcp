import { afterEach, describe, expect, it } from 'bun:test';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AuthenticateRequest } from '../access/ports.ts';
import { authenticateTailscale, parseAccessPolicy } from '../access/verbs.ts';
import { createGTasksMock } from '../integrations/gtasks/mock.ts';
import { type RunningHttpMcpServer, startStreamableHttpServer } from '../integrations/mcp/http.ts';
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
