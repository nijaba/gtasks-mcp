/**
 * Access: who is calling the MCP server over HTTP, and which Google accounts they may use (D47-D50, proposed).
 * Authentication is modular: each Auth Provider turns a request into a Principal or declines; the Access Policy
 * then maps the Principal to its Accounts (one Principal, many Accounts).
 */

/** Where a Principal's identity came from (D47). `local` is the owner on stdio and the CLI. */
export type AuthProviderName = 'tailscale' | 'oauth' | 'local';

/** Someone the server has authenticated (D47). `subject` is stable per provider (a login or a `sub`). */
export type Principal = {
  readonly provider: AuthProviderName;
  readonly subject: string;
  readonly display?: string;
};

/** Which socket a request arrived on: only the unix socket can carry trusted Tailscale identity headers (D48). */
export type Listener = 'tcp' | 'unix';

/** What an Auth Provider sees of an HTTP request (D47). Header names are lowercase. */
export type AuthRequest = {
  readonly headers: Readonly<Record<string, string | undefined>>;
  readonly listener: Listener;
};

/**
 * What an Auth Provider says about a request (D47): who it is, that it has nothing to say (the next provider is
 * asked), or that the request carries credentials it rejects (the request is refused, no other provider is asked).
 */
export type AuthOutcome =
  | { readonly kind: 'authenticated'; readonly principal: Principal }
  | { readonly kind: 'not-mine' }
  | { readonly kind: 'rejected'; readonly reason: string; readonly code: AuthRejection };

/**
 * Why credentials were rejected (D56): `invalid` is the caller's fault (a bad, expired or forged credential);
 * `unavailable` is ours (the issuer's keys could not be fetched), so the caller should retry rather than sign in again.
 */
export type AuthRejection = 'invalid' | 'unavailable';

/** How a Principal may use an Account (D49). */
export type GrantMode = 'read-only' | 'read-write';

/** One line of the Access Policy: a Principal and the Accounts it may use (D49). */
export type AccessRule = {
  readonly provider: AuthProviderName;
  readonly subject: string;
  /** Account name -> mode, in the order given; the first is the default unless `defaultAccount` says otherwise. */
  readonly accounts: readonly { readonly account: string; readonly mode: GrantMode }[];
  readonly defaultAccount: string;
};

/** OAuth 2.1 resource-server settings, MCP 2025-11-25 authorization (D50). */
export type OAuthResourceConfig = {
  /** The authorization server's issuer URL; tokens must carry it as `iss`. */
  readonly issuer: string;
  /** This MCP endpoint's URL; tokens must carry it in `aud` (RFC 8707 resource indicator). */
  readonly resource: string;
  /**
   * Other `aud` values accepted from this issuer (D52): Google's ID tokens carry the OAuth client id, not the
   * resource URL.
   */
  readonly audiences?: readonly string[];
  /** Where the issuer publishes its signing keys; discovered from the issuer when left out. */
  readonly jwksUri?: string;
  /**
   * How this issuer's access tokens are checked (D58): `jwt` (default) verifies a signed JWT against the issuer's
   * keys; `google-tokeninfo` asks Google about an opaque Google access token; `introspection` asks the issuer's
   * RFC 7662 introspection endpoint (tsidp).
   */
  readonly tokenCheck?: 'jwt' | 'google-tokeninfo' | 'introspection';
  /** The RFC 7662 endpoint; discovered from the issuer's metadata when left out (D58). */
  readonly introspectionEndpoint?: string;
  /** Client credentials sent to the introspection endpoint, when it requires them (D58). */
  readonly introspectionClientId?: string;
  /** A file holding the matching client secret, kept out of the policy itself (D58). */
  readonly introspectionClientSecretFile?: string;
  /**
   * The scopes a client should ask this issuer for (D59), published as `scopes_supported`; `openid email` when the
   * Principal is named by email, else `openid`.
   */
  readonly scopes?: readonly string[];
  /**
   * Publish this server as the authorization server for this issuer (proposed D64): the resource metadata names this
   * server's origin, which serves the issuer's own metadata with an `authorization_endpoint` that asks for a refresh
   * token (`access_type=offline&prompt=consent`), so clients keep their sign-in past an hour without a metadata
   * override of their own.
   */
  readonly offlineAccess?: boolean;
  /** Refuse an `http:` issuer, resource or key URL (D55). */
  readonly requireHttps?: boolean;
  /** Refuse tokens without `iat` or living longer than this from `iat` to `exp` (D56). */
  readonly maxLifetimeSeconds?: number;
  /** Which claim names the Principal: `email` (default, D53) or `sub`. */
  readonly subjectClaim: 'sub' | 'email';
};

/** The Access Policy, read from `access.json` (D49). */
export type AccessPolicy = {
  readonly tailscale: boolean;
  /** The trusted issuers, each checked on its own; all share one resource URL (D52). */
  readonly oauth: readonly OAuthResourceConfig[];
  readonly rules: readonly AccessRule[];
};

/** What a Principal may do: its Accounts and modes, and the one used when a call names none (D49). */
export type Grant = {
  readonly principal: Principal;
  readonly accounts: ReadonlyMap<string, GrantMode>;
  readonly defaultAccount: string;
};

export type AccessErrorCode = 'invalid_policy' | 'unauthenticated' | 'forbidden';

export type AccessError = {
  readonly code: AccessErrorCode;
  readonly message: string;
};

/** How many requests one key (a client address or a Principal) may make per window (D57). */
export type RateLimit = {
  readonly requests: number;
  readonly windowMs: number;
};

/** One key's count in its current window (D57). */
export type RateWindow = {
  readonly startedAtMs: number;
  readonly count: number;
};

/** Requests per client address per minute, counted before authentication (D57). */
export const CLIENT_RATE_LIMIT: RateLimit = { requests: 300, windowMs: 60_000 };

/** Requests per Principal per minute (D57). */
export const PRINCIPAL_RATE_LIMIT: RateLimit = { requests: 120, windowMs: 60_000 };

/** The longest an OAuth token may live, from `iat` to `exp`, under `--public` (D56): an hour, as Google's do. */
export const PUBLIC_MAX_TOKEN_LIFETIME_SECONDS = 3600;
