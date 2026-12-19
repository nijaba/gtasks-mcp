import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { OAuthResourceConfig } from '../access/nouns.ts';
import type { AuthenticateRequest } from '../access/ports.ts';
import { authenticateTailscale, parseAccessPolicy } from '../access/verbs.ts';
import { type AccountName, DEFAULT_ACCOUNT } from '../auth/nouns.ts';
import { parseAccountName, parseReadOnlyEnv, resolveAccessPolicyPath } from '../auth/verbs.ts';
import { validateApiBaseUrl } from '../cli/verbs.ts';
import { nonLoopbackWarning, parseAllowedList } from '../http/queries.ts';
import { httpAccessStartup } from '../http/verbs.ts';
import { readNodeEnv } from '../integrations/env/node.ts';
import { createNodeFsStore } from '../integrations/fs/store.ts';
import { createGTasksRestClient } from '../integrations/gtasks/client.ts';
import { parseServerArgs } from '../integrations/mcp/args.ts';
import { startStreamableHttpServer } from '../integrations/mcp/http.ts';
import { createGTasksMcpServer } from '../integrations/mcp/server.ts';
import { createGoogleOAuthAdapter } from '../integrations/oauth/client.ts';
import { createAuthRuntime } from '../integrations/oauth/runtime.ts';
import {
  createOAuthBearerProvider,
  protectedResourceMetadata,
  wwwAuthenticateHeader,
} from '../integrations/oauth-resource/provider.ts';
import type { McpService } from '../mcp/ports.ts';
import { err, ok, type Result } from '../shared/types.ts';
import { type AccessGateDeps, createAccessGate } from './http-access.ts';
import { createMcpService, type McpAccounts } from './mcp-service.ts';

export const createLiveMcpService = (
  options: { readonly readOnly?: boolean } = {},
): Result<
  {
    readonly service: McpService;
    readonly readOnly: boolean;
    readonly serviceFor: AccessGateDeps['serviceFor'];
    readonly storedAccounts: AccessGateDeps['storedAccounts'];
  },
  string
> => {
  const baseUrlRes = validateApiBaseUrl(process.env.GTASKS_API_BASE_URL);
  if (!baseUrlRes.ok) return baseUrlRes;

  const envReadOnly = parseReadOnlyEnv(readNodeEnv());
  if (!envReadOnly.ok) return err(envReadOnly.error.message);
  const configuredReadOnly = options.readOnly === true || envReadOnly.value;

  const baseUrl = baseUrlRes.value;
  /** A service acting as one Account, with its own credentials and Access Mode (D30, D43). */
  const serviceForAccount = (
    account: AccountName,
    accounts?: McpAccounts,
    readOnly: boolean = configuredReadOnly,
  ): McpService => {
    const auth = createAuthRuntime({
      readEnv: readNodeEnv,
      fs: createNodeFsStore(),
      oauth: createGoogleOAuthAdapter(),
      account,
    });
    const gtasks = createGTasksRestClient({
      ...(baseUrl !== undefined ? { baseUrl } : {}),
      getAccessToken: async (): Promise<Result<string, string>> => {
        const session = await auth.loadActiveSession();
        if (!session.ok) {
          return err(session.error.message);
        }
        return ok(session.value.accessToken);
      },
    });
    return createMcpService({
      gtasks,
      ...(readOnly ? { readOnly: true } : {}),
      ...(accounts !== undefined ? { accounts } : {}),
      ...(account !== DEFAULT_ACCOUNT ? { selfAccount: account } : {}),
      getAccessMode: async (): Promise<Result<'read-only' | 'read-write', string>> => {
        const modeRes = await auth.getAccessMode(readOnly);
        if (!modeRes.ok) return err(modeRes.error.message);
        return ok(modeRes.value);
      },
    });
  };

  const accountLister = createAuthRuntime({
    readEnv: readNodeEnv,
    fs: createNodeFsStore(),
    oauth: createGoogleOAuthAdapter(),
  });
  const others = new Map<AccountName, McpService>();
  const accounts: McpAccounts = {
    list: async () => {
      const listed = await accountLister.listAccounts();
      return listed.ok ? ok(listed.value) : err(listed.error.message);
    },
    serviceFor: async (name) => {
      const account = parseAccountName(name);
      if (!account.ok) return err(account.error.message);
      const listed = await accountLister.listAccounts();
      if (!listed.ok) return err(listed.error.message);
      if (!listed.value.includes(account.value)) {
        return err(
          `Account "${account.value}" not found. Available: ${listed.value.join(', ') || 'none'}. Run \`gtasks auth login --account ${account.value}\` to add it.`,
        );
      }
      const cached = others.get(account.value) ?? serviceForAccount(account.value);
      others.set(account.value, cached);
      return ok(cached);
    },
  };

  const service = serviceForAccount(DEFAULT_ACCOUNT, accounts);

  /** A service for one Account at a mode the Access Policy chose (D49), for the HTTP access gate. */
  const serviceFor: AccessGateDeps['serviceFor'] = (name, opts) => {
    const account = parseAccountName(name);
    const resolved = account.ok ? account.value : DEFAULT_ACCOUNT;
    return serviceForAccount(resolved, opts.accounts, opts.readOnly);
  };

  return ok({ service, readOnly: configuredReadOnly, serviceFor, storedAccounts: accounts.list });
};

/**
 * Builds the HTTP access gate from the Access Policy file (D47-D50), or nothing when there is no file: the server
 * then serves every request that passes the Host/Origin guards, as before (D26).
 */
const loadAccessGate = async (live: {
  readonly readOnly: boolean;
  readonly serviceFor: AccessGateDeps['serviceFor'];
  readonly storedAccounts: AccessGateDeps['storedAccounts'];
}): Promise<
  Result<
    | {
        readonly authorize: ReturnType<typeof createAccessGate>;
        readonly resourceMetadata?: { readonly path: string; readonly body: unknown };
      }
    | undefined,
    string
  >
> => {
  const path = resolveAccessPolicyPath(readNodeEnv());
  const raw = await createNodeFsStore().readFile(path);
  if (!raw.ok) return err(raw.error);
  if (raw.value === undefined) return ok(undefined);
  const policy = parseAccessPolicy(raw.value, (name) => parseAccountName(name).ok);
  if (!policy.ok) return err(`${path}: ${policy.error.message}`);
  const providers: AuthenticateRequest[] = [];
  if (policy.value.tailscale) providers.push(async (request) => authenticateTailscale(request));
  const [firstIssuer, ...otherIssuers] = policy.value.oauth;
  const metadata = firstIssuer !== undefined ? oauthMetadataRoute(firstIssuer) : undefined;
  for (const config of policy.value.oauth) {
    providers.push(createOAuthBearerProvider({ config, now: () => new Date() }));
  }
  if (providers.length === 0) return err(`${path}: no Auth Provider is enabled`);
  const authorize = createAccessGate({
    policy: policy.value,
    providers,
    ...(metadata !== undefined ? { wwwAuthenticate: wwwAuthenticateHeader(metadata.url) } : {}),
    serviceFor: live.serviceFor,
    storedAccounts: live.storedAccounts,
    serverReadOnly: live.readOnly,
    audit: (line) => process.stderr.write(`${line}\n`),
    now: () => new Date(),
  });
  return ok({
    authorize,
    ...(metadata !== undefined && firstIssuer !== undefined
      ? { resourceMetadata: { path: metadata.path, body: protectedResourceMetadata([firstIssuer, ...otherIssuers]) } }
      : {}),
  });
};

/**
 * Where the Protected Resource Metadata is served (D50, RFC 9728 §3.1): the well-known prefix inserted before the
 * resource URL's path, so `https://h/mcp` publishes at `https://h/.well-known/oauth-protected-resource/mcp`.
 */
const oauthMetadataRoute = (config: OAuthResourceConfig): { readonly path: string; readonly url: string } => {
  const resource = new URL(config.resource);
  const suffix = resource.pathname === '/' ? '' : resource.pathname;
  const path = `/.well-known/oauth-protected-resource${suffix}`;
  return { path, url: `${resource.origin}${path}` };
};

export const startStdioServer = async (options: { readonly readOnly?: boolean } = {}): Promise<void> => {
  const live = createLiveMcpService(options);
  if (!live.ok) {
    process.stderr.write(`${live.error}\n`);
    process.exit(1);
  }
  const server = createGTasksMcpServer(live.value.service, {
    ...(live.value.readOnly ? { readOnly: true } : {}),
  });
  const transport = new StdioServerTransport();
  await server.connect(transport);
};

export const runServerMain = async (argv: readonly string[]): Promise<void> => {
  const parsed = parseServerArgs(argv);
  if (!parsed.ok) {
    process.stderr.write(`${parsed.error}\n`);
    process.exit(1);
  }

  const mode = parsed.value;
  switch (mode.kind) {
    case 'stdio':
      await startStdioServer({ ...(mode.readOnly === true ? { readOnly: true } : {}) });
      return;
    case 'http': {
      const live = createLiveMcpService({ ...(mode.readOnly === true ? { readOnly: true } : {}) });
      if (!live.ok) {
        process.stderr.write(`${live.error}\n`);
        process.exit(1);
      }
      const warning = nonLoopbackWarning(mode.host);
      if (warning !== undefined) {
        process.stderr.write(`Warning: ${warning}\n`);
      }
      const allowedHosts = parseAllowedList(process.env.GTASKS_ALLOWED_HOSTS);
      const allowedOrigins = parseAllowedList(process.env.GTASKS_ALLOWED_ORIGINS);
      const gate = await loadAccessGate(live.value);
      if (!gate.ok) {
        process.stderr.write(`${gate.error}\n`);
        process.exit(1);
      }
      const startup = httpAccessStartup(gate.value !== undefined, mode.noAuth === true);
      if (!startup.ok) {
        process.stderr.write(`${startup.error}\n`);
        process.exit(1);
      }
      const running = await startStreamableHttpServer({
        service: live.value.service,
        host: mode.host,
        port: mode.port,
        ...(mode.socket !== undefined ? { socketPath: mode.socket } : {}),
        ...(gate.value !== undefined ? { authorize: gate.value.authorize } : {}),
        ...(gate.value?.resourceMetadata !== undefined ? { resourceMetadata: gate.value.resourceMetadata } : {}),
        ...(live.value.readOnly ? { readOnly: true } : {}),
        ...(allowedHosts.length > 0 ? { allowedHosts } : {}),
        ...(allowedOrigins.length > 0 ? { allowedOrigins } : {}),
      });
      process.stderr.write(`gtasks-mcp Streamable HTTP listening on ${running.url}\n`);
      const shutdown = (): void => {
        void running.close().finally(() => process.exit(0));
      };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
      return;
    }
    default:
      return mode satisfies never;
  }
};
