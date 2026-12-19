import type { AccessPolicy, AuthRequest, Grant, Principal } from '../access/nouns.ts';
import type { AuthenticateRequest } from '../access/ports.ts';
import { auditLine, grantedAccounts } from '../access/queries.ts';
import { authorizeAccount, grantFor } from '../access/verbs.ts';
import type { McpToolResult } from '../mcp/nouns.ts';
import type { McpService } from '../mcp/ports.ts';
import { err, ok, type Result } from '../shared/types.ts';
import type { McpAccounts } from './mcp-service.ts';

/** Why an HTTP request was turned away before reaching MCP (D47, D49). */
export type AccessRefusal = {
  readonly status: 401 | 403;
  readonly message: string;
  readonly wwwAuthenticate?: string;
};

/** What an allowed request gets: a service acting for its Principal, and whether every Account it may use is read-only. */
export type AccessGranted = {
  readonly principal: Principal;
  readonly service: McpService;
  readonly readOnly: boolean;
};

export type AccessGateDeps = {
  readonly policy: AccessPolicy;
  /** The Auth Providers, asked in order (D47). */
  readonly providers: readonly AuthenticateRequest[];
  /** A service acting as one Account; `readOnly` already folds in the server's own read-only setting (D30). */
  readonly serviceFor: (
    account: string,
    options: { readonly readOnly: boolean; readonly accounts?: McpAccounts; readonly selfAccount?: string },
  ) => McpService;
  /** The Accounts with stored credentials (D43). */
  readonly storedAccounts: () => Promise<Result<readonly string[], string>>;
  readonly serverReadOnly: boolean;
  /** Sent on 401 when a provider can tell clients how to authenticate (OAuth, D50). */
  readonly wwwAuthenticate?: string;
  readonly audit: (line: string) => void;
  readonly now: () => Date;
};

const accountArg = (rawArgs: unknown): string | undefined =>
  typeof rawArgs === 'object' && rawArgs !== null && 'account' in rawArgs && typeof rawArgs.account === 'string'
    ? rawArgs.account.trim().toLowerCase()
    : undefined;

/** The service a Grant gets (D49): its default Account, its other Accounts by name, each at its granted mode. */
const serviceForGrant = (deps: AccessGateDeps, grant: Grant): Result<AccessGranted, AccessRefusal> => {
  const own = authorizeAccount(grant, undefined);
  if (!own.ok) return err({ status: 403, message: own.error.message });
  const readOnlyFor = (mode: string): boolean => deps.serverReadOnly || mode === 'read-only';
  const accounts: McpAccounts = {
    list: async () => {
      const stored = await deps.storedAccounts();
      if (!stored.ok) return stored;
      return ok(grantedAccounts(grant).filter((account) => stored.value.includes(account)));
    },
    serviceFor: async (name) => {
      const allowed = authorizeAccount(grant, name);
      if (!allowed.ok) return err(allowed.error.message);
      const stored = await deps.storedAccounts();
      if (!stored.ok) return stored;
      if (!stored.value.includes(allowed.value.account)) {
        return err(
          `Account "${allowed.value.account}" is not signed in on this server. Run \`gtasks auth login --account ${allowed.value.account}\` there.`,
        );
      }
      return ok(deps.serviceFor(allowed.value.account, { readOnly: readOnlyFor(allowed.value.mode) }));
    },
  };
  const base = deps.serviceFor(own.value.account, {
    readOnly: readOnlyFor(own.value.mode),
    accounts,
    selfAccount: own.value.account,
  });
  const audited: McpService = {
    ...base,
    callTool: async (name: string, rawArgs: unknown): Promise<McpToolResult> => {
      const requested = accountArg(rawArgs);
      const allowed = authorizeAccount(grant, requested);
      const result = await base.callTool(name, rawArgs);
      deps.audit(
        auditLine({
          at: deps.now(),
          principal: grant.principal,
          tool: name,
          account: requested ?? grant.defaultAccount,
          mode: allowed.ok ? allowed.value.mode : 'none',
          outcome: !allowed.ok ? 'refused' : result.isError ? 'error' : 'ok',
        }),
      );
      return result;
    },
  };
  const allReadOnly = [...grant.accounts.values()].every((mode) => readOnlyFor(mode));
  return ok({ principal: grant.principal, service: audited, readOnly: allReadOnly });
};

/**
 * The HTTP access gate (D47, D49): asks the Auth Providers in order until one decides, maps the Principal to its
 * Grant, and hands back a service that acts only within it. No Principal is a 401; a Principal with no rule is a 403.
 */
export const createAccessGate =
  (deps: AccessGateDeps) =>
  async (request: AuthRequest): Promise<Result<AccessGranted, AccessRefusal>> => {
    const challenge = deps.wwwAuthenticate !== undefined ? { wwwAuthenticate: deps.wwwAuthenticate } : {};
    for (const provider of deps.providers) {
      const outcome = await provider(request);
      switch (outcome.kind) {
        case 'not-mine':
          continue;
        case 'rejected':
          return err({ status: 401, message: `Unauthorized: ${outcome.reason}`, ...challenge });
        case 'authenticated': {
          const grant = grantFor(deps.policy, outcome.principal);
          if (!grant.ok) return err({ status: 403, message: `Forbidden: ${grant.error.message}` });
          return serviceForGrant(deps, grant.value);
        }
        default:
          return outcome satisfies never;
      }
    }
    return err({ status: 401, message: 'Unauthorized: no credentials this server accepts', ...challenge });
  };
