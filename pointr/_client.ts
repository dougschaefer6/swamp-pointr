import { z } from "npm:zod@4.3.6";

/**
 * Shared Pointr Cloud API client, schemas, and context types for the
 * `@dougschaefer/pointr-*` models.
 *
 * Pointr Cloud is a per-customer instance (`baseUrl`) exposing versioned
 * services under `{baseUrl}/api/v10/{identity|content/draft|content/published|
 * content/publisher|content/webhooks|...}`. Everything below a client is
 * addressed by GUID: client (`clientIdentifier`) → site (`sid`) → building
 * (`bid`) → level (`lvl`) → features. Features are GeoJSON with a Pointr id
 * (`fid`) and an optional, unique external id (`eid`).
 *
 * Authentication is a token exchange against the per-client identity service:
 *
 *     POST {baseUrl}/api/v10/identity/clients/{clientIdentifier}/auth/token
 *     {"grant_type":"client_credentials","client_id":"<clientIdentifier>","client_secret":"<licenseKey>"}
 *
 * The license key is the same "client secret" the Web SDK uses. A
 * client-credentials token carries the `Sdk` role and is expected to read
 * published content only. Draft edits and publishing need a Pointr Cloud user
 * with Editor or Admin rights, exchanged with `grant_type: "password"`; set
 * `username` and `password` in the global arguments to use that grant instead.
 *
 * Credentials come from globalArguments, normally resolved from a vault:
 *
 *     licenseKey: ${{ vault.get(pointr, license-key) }}
 *
 * Tokens, license keys and passwords are never logged, written to a resource,
 * or echoed into an error. Errors carry the HTTP status, the verb and path,
 * and Pointr's own message only.
 *
 * Two traps shape this client:
 *
 * 1. **POST on a feature collection endpoint is a destructive replace.** On
 *    `.../pois`, `.../features`, `.../beacons` and their siblings, POST deletes
 *    every feature of that class in scope before inserting the payload. This
 *    client never POSTs to those endpoints; writes use `PUT .../features`
 *    (add-or-update) or the single-feature endpoint.
 * 2. **Error bodies come in two envelopes.** v9 returns `{message}`; v10 also
 *    returns `{error:{code,message}}`. {@link pointrErrorMessage} reads both.
 */

/** Connection settings for one Pointr Cloud client. */
export const PointrGlobalArgsSchema = z.object({
  // Not .url(): workflow steps validate before vault expressions resolve.
  baseUrl: z.string().min(1).describe(
    "Pointr Cloud instance API URL, https only, e.g. https://<tenant>-api.pointr.cloud. Use: ${{ vault.get(pointr, base-url) }}",
  ),
  clientIdentifier: z.string().min(1).describe(
    "Pointr client identifier (GUID). Use: ${{ vault.get(pointr, client-identifier) }}",
  ),
  licenseKey: z.string().optional().meta({ sensitive: true }).describe(
    "License key (client secret) for the client-credentials grant. Use: ${{ vault.get(pointr, license-key) }}",
  ),
  username: z.string().optional().describe(
    "Pointr Cloud user for the password grant (needed for draft edits and publishing)",
  ),
  password: z.string().optional().meta({ sensitive: true }).describe(
    "Password for `username`. Use: ${{ vault.get(pointr, service-password) }}",
  ),
  apiVersion: z.enum(["v10", "v9"]).default("v10").describe(
    "API major version in the path",
  ),
  timeoutMs: z.number().int().positive().default(30000).describe(
    "Per-request timeout in milliseconds",
  ),
  maxRetries: z.number().int().min(0).max(10).default(3).describe(
    "Retries for 429 (any verb) and 5xx (GET and PUT only), honouring Retry-After up to 60 seconds",
  ),
});

/** Resolved connection settings for one Pointr Cloud client. */
export type PointrGlobalArgs = z.infer<typeof PointrGlobalArgsSchema>;

/** Raised for any non-2xx answer from Pointr Cloud. Never carries a credential. */
export class PointrApiError extends Error {
  /** HTTP status code (0 when no response arrived). */
  readonly status: number;
  /** HTTP verb of the failed call. */
  readonly method: string;
  /** Request path (no query string, no host). */
  readonly path: string;

  constructor(status: number, method: string, path: string, detail: string) {
    super(
      `Pointr ${method} ${path} failed: HTTP ${status}${
        detail ? ` (${detail})` : ""
      }${statusHint(status)}`,
    );
    this.name = "PointrApiError";
    this.status = status;
    this.method = method;
    this.path = path;
  }
}

function statusHint(status: number): string {
  switch (status) {
    case 401:
      return " — the token was rejected; check the license key or user credentials";
    case 403:
      return " — authenticated but not permitted; a client-credentials (Sdk) token cannot edit draft content or publish, use a Pointr Cloud user with Editor/Admin rights";
    case 404:
      return " — not found; check the client, site, building and level identifiers";
    case 409:
      return " — conflict; an fid or eid is already in use";
    case 422:
      return " — validation failed; check required feature properties";
    default:
      return "";
  }
}

/** Pull Pointr's human message out of either error envelope. */
export function pointrErrorMessage(body: unknown): string {
  if (body && typeof body === "object") {
    const b = body as Record<string, unknown>;
    if (b.error && typeof b.error === "object") {
      const e = b.error as Record<string, unknown>;
      const parts = [e.code, e.message].filter((p) =>
        typeof p === "string" || typeof p === "number"
      );
      if (parts.length) return parts.join(": ");
    }
    if (typeof b.error === "string") return b.error;
    if (typeof b.message === "string") return b.message;
    if (typeof b.title === "string") return b.title;
  }
  if (typeof body === "string") return body.slice(0, 200);
  return "";
}

/** Which grant the global arguments select. */
export function grantType(
  g: PointrGlobalArgs,
): "password" | "client_credentials" {
  if (g.username && g.password) return "password";
  if (g.licenseKey) return "client_credentials";
  throw new Error(
    "Pointr credentials missing: set licenseKey (client credentials) or username + password (password grant) in the global arguments",
  );
}

interface CachedToken {
  token: string;
  expiresAt: number;
}

const tokenCache = new Map<string, CachedToken>();

/** Clear the in-process token cache (tests). */
export function clearTokenCache(): void {
  tokenCache.clear();
}

/** Describe a fetch failure (DNS, TLS, timeout) without any credential. */
function networkDetail(err: unknown): string {
  return err instanceof Error ? `${err.name}: ${err.message}` : String(err);
}

/** Strip trailing slashes; refuse anything but https so credentials never go out in clear. */
function trimBase(baseUrl: string): string {
  if (!/^https:\/\//i.test(baseUrl)) {
    throw new Error("Pointr baseUrl must start with https://");
  }
  return baseUrl.replace(/\/+$/, "");
}

/** Token endpoint path for the configured API version. */
export function tokenPath(g: PointrGlobalArgs): string {
  return `/api/${g.apiVersion}/identity/clients/${
    encodeURIComponent(g.clientIdentifier)
  }/auth/token`;
}

/**
 * Exchange credentials for a bearer token, cached per instance, client and
 * grant until five minutes before expiry.
 */
export async function getToken(g: PointrGlobalArgs): Promise<string> {
  const grant = grantType(g);
  const key = `${trimBase(g.baseUrl)}|${g.clientIdentifier}|${grant}|${
    g.username ?? ""
  }`;
  const cached = tokenCache.get(key);
  if (cached && cached.expiresAt > Date.now()) return cached.token;

  const body = grant === "password"
    ? { grant_type: "password", username: g.username, password: g.password }
    : {
      grant_type: "client_credentials",
      client_id: g.clientIdentifier,
      client_secret: g.licenseKey,
    };
  const path = tokenPath(g);
  let res: Response;
  try {
    res = await fetch(`${trimBase(g.baseUrl)}${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(g.timeoutMs),
    });
  } catch (err) {
    throw new PointrApiError(0, "POST", path, networkDetail(err));
  }
  const parsed = await readBody(res);
  if (!res.ok) {
    throw new PointrApiError(
      res.status,
      "POST",
      path,
      pointrErrorMessage(parsed),
    );
  }
  const obj = (parsed ?? {}) as Record<string, unknown>;
  // v8 wrapped the token in `result`; accept both shapes.
  const inner = (obj.result && typeof obj.result === "object")
    ? obj.result as Record<string, unknown>
    : obj;
  const token = inner.access_token;
  if (typeof token !== "string" || !token) {
    throw new PointrApiError(
      res.status,
      "POST",
      path,
      "token response had no access_token",
    );
  }
  const ttl = typeof inner.expires_in === "number" ? inner.expires_in : 7200;
  tokenCache.set(key, {
    token,
    expiresAt: Date.now() + Math.max(ttl - 300, 30) * 1000,
  });
  return token;
}

async function readBody(res: Response): Promise<unknown> {
  const text = await res.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

/** Options for {@link pointrRequest}. */
export interface RequestOptions {
  /** HTTP verb (default GET). */
  method?: "GET" | "PUT" | "POST" | "DELETE";
  /** JSON body. */
  body?: unknown;
  /** Query parameters; undefined values are dropped. */
  query?: Record<string, string | number | boolean | undefined>;
}

/** Longest wait honoured from a Retry-After header or backoff step. */
export const MAX_RETRY_WAIT_MS = 60_000;

/**
 * Verbs whose 5xx answers are retried. PUT on `.../features` is an
 * add-or-update and safe to repeat; a POST (publish) that Pointr may already
 * have accepted is not re-sent.
 */
const RETRY_5XX_METHODS = new Set(["GET", "PUT"]);

/** Whether a status is worth retrying for this verb: 429 always, 5xx only for idempotent verbs. */
export function isRetryable(method: string, status: number): boolean {
  if (status === 429) return true;
  return status >= 500 && RETRY_5XX_METHODS.has(method.toUpperCase());
}

/**
 * Milliseconds before retry `attempt` (0-based): Retry-After seconds when
 * present and positive, else exponential backoff, both capped at
 * {@link MAX_RETRY_WAIT_MS}.
 */
export function retryWaitMs(
  retryAfter: string | null,
  attempt: number,
): number {
  const seconds = Number(retryAfter);
  const ms = retryAfter !== null && Number.isFinite(seconds) && seconds > 0
    ? seconds * 1000
    : 2 ** attempt * 1000;
  return Math.min(ms, MAX_RETRY_WAIT_MS);
}

/**
 * Call a Pointr Cloud path relative to `{baseUrl}/api/{version}/`, with a
 * cached bearer token. Re-authenticates once on 401 with a fresh token, and
 * retries 429 (any verb) and 5xx (GET and PUT) up to `maxRetries` times,
 * honouring a capped Retry-After.
 */
export async function pointrRequest(
  g: PointrGlobalArgs,
  relPath: string,
  opts: RequestOptions = {},
): Promise<unknown> {
  const method = opts.method ?? "GET";
  const path = `/api/${g.apiVersion}/${relPath.replace(/^\/+/, "")}`;
  const url = new URL(`${trimBase(g.baseUrl)}${path}`);
  for (const [k, v] of Object.entries(opts.query ?? {})) {
    if (v !== undefined) url.searchParams.set(k, String(v));
  }
  const maxRetries = g.maxRetries ?? 3;
  let reauthed = false;
  for (let retry = 0;;) {
    const token = await getToken(g);
    let res: Response;
    try {
      res = await fetch(url, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          accept: "application/json",
          ...(opts.body !== undefined
            ? { "content-type": "application/json" }
            : {}),
        },
        body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
        signal: AbortSignal.timeout(g.timeoutMs),
      });
    } catch (err) {
      throw new PointrApiError(0, method, path, networkDetail(err));
    }
    const parsed = await readBody(res);
    if (res.status === 401 && !reauthed) {
      reauthed = true;
      tokenCache.clear();
      continue;
    }
    if (isRetryable(method, res.status) && retry < maxRetries) {
      await new Promise((r) =>
        setTimeout(r, retryWaitMs(res.headers.get("retry-after"), retry))
      );
      retry++;
      continue;
    }
    if (!res.ok) {
      throw new PointrApiError(
        res.status,
        method,
        path,
        pointrErrorMessage(parsed),
      );
    }
    return parsed;
  }
}

/** Content stage: draft (editable) or published (what SDKs and kiosks see). */
export const StageSchema = z.enum(["draft", "published"]);

/** Content stage. */
export type Stage = z.infer<typeof StageSchema>;

/** Scope selector for feature reads and writes. */
export const ScopeSchema = z.object({
  siteId: z.string().min(1).describe("Site identifier (sid)"),
  buildingId: z.string().optional().describe(
    "Building identifier (bid); narrows to one building",
  ),
  level: z.union([z.string(), z.number()]).optional().describe(
    "Level index (lvl) or level identifier; requires buildingId",
  ),
});

/** Scope selector for feature reads and writes. */
export type Scope = z.infer<typeof ScopeSchema>;

/** Path prefix for a client at a stage, e.g. `content/draft/clients/{cid}`. */
export function clientPath(g: PointrGlobalArgs, stage: Stage): string {
  return `content/${stage}/clients/${encodeURIComponent(g.clientIdentifier)}`;
}

/** Path of a site / building / level scope under a stage. */
export function scopePath(g: PointrGlobalArgs, stage: Stage, s: Scope): string {
  if (s.level !== undefined && !s.buildingId) {
    throw new Error("level requires buildingId");
  }
  let p = `${clientPath(g, stage)}/sites/${encodeURIComponent(s.siteId)}`;
  if (s.buildingId) p += `/buildings/${encodeURIComponent(s.buildingId)}`;
  if (s.level !== undefined) {
    p += `/levels/${encodeURIComponent(String(s.level))}`;
  }
  return p;
}

/** A GeoJSON feature as Pointr returns it. */
// passthrough() is deliberate on raw vendor payloads: Pointr adds properties
// over time and stored features should keep them.
export const FeatureSchema = z.object({
  type: z.string().optional(),
  properties: z.record(z.string(), z.unknown()).optional(),
  geometry: z.unknown().optional(),
}).passthrough();

/** A GeoJSON feature as Pointr returns it. */
export type Feature = z.infer<typeof FeatureSchema>;

/** Short description of a body's shape for an unrecognised-envelope error. */
export function describeShape(body: unknown): string {
  if (body === null || body === undefined) return "an empty body";
  if (Array.isArray(body)) return "an array";
  if (typeof body === "object") {
    const keys = Object.keys(body as Record<string, unknown>).slice(0, 8);
    return `an object with keys [${keys.join(", ")}]`;
  }
  return `a ${typeof body}`;
}

/**
 * Extract the feature array from a FeatureCollection, a bare array, or either
 * wrapped in `result`. Throws on any other shape, so a changed or wrapped
 * response can never be stored as "no features".
 */
export function featuresOf(body: unknown): Feature[] {
  if (Array.isArray(body)) return body as Feature[];
  if (body && typeof body === "object") {
    const b = body as Record<string, unknown>;
    if (Array.isArray(b.features)) return b.features as Feature[];
    if (b.result && typeof b.result === "object") return featuresOf(b.result);
  }
  throw new Error(
    `Unrecognised Pointr response: expected a FeatureCollection or feature array, got ${
      describeShape(body)
    }`,
  );
}

/**
 * Extract one feature from a single-feature read: a bare Feature, a
 * one-element FeatureCollection, or either wrapped in `result`. Throws on any
 * other shape.
 */
export function singleFeature(body: unknown): Feature {
  if (body && typeof body === "object" && !Array.isArray(body)) {
    const b = body as Record<string, unknown>;
    if (b.result && typeof b.result === "object") {
      return singleFeature(b.result);
    }
    if (Array.isArray(b.features)) {
      if (b.features.length > 0) return b.features[0] as Feature;
    } else if (b.properties && typeof b.properties === "object") {
      return b as Feature;
    }
  }
  if (Array.isArray(body) && body.length > 0) return body[0] as Feature;
  throw new Error(
    `Unrecognised Pointr response: expected one feature, got ${
      describeShape(body)
    }`,
  );
}

/** Read a property from a feature. */
export function prop(f: Feature, key: string): unknown {
  return f.properties?.[key];
}

/** Feature type: v10 `mainType[/subType]`, or v9 `typeCode`. */
export function featureType(f: Feature): string | undefined {
  const main = prop(f, "mainType");
  const sub = prop(f, "subType");
  if (typeof main === "string") {
    return typeof sub === "string" && sub !== main ? `${main}/${sub}` : main;
  }
  const tc = prop(f, "typeCode");
  return typeof tc === "string" ? tc : undefined;
}

/** Turn an arbitrary string into a data-instance-safe slug. */
export function slugify(value: string): string {
  const s = value.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(
    /^-+|-+$/g,
    "",
  );
  return s || "item";
}

/** Data instance name for a feature: name slug plus a short fid suffix. */
export function featureSlug(f: Feature): string {
  const fid = String(prop(f, "fid") ?? "");
  const name = String(prop(f, "name") ?? featureType(f) ?? "feature");
  return `${slugify(name).slice(0, 48)}-${fid.slice(0, 8) || "nofid"}`;
}

/** Decode a JWT payload without verifying it (for reporting claims only). */
export function decodeJwtClaims(token: string): Record<string, unknown> {
  const part = token.split(".")[1];
  if (!part) return {};
  try {
    const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
    const pad = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    return JSON.parse(atob(pad));
  } catch {
    return {};
  }
}

/** Structured logger surface used by these models. Only `info` is visible without `-v`. */
export interface MethodLogger {
  /** Log an informational message. */
  info: (msg: string, props?: Record<string, unknown>) => void;
}

/** Handle returned by `writeResource`. */
export interface DataHandle {
  /** Data artifact name. */
  name: string;
}

/** Method context fields these models use. */
export interface MethodContext {
  /** Validated global arguments from the model definition. */
  globalArgs: PointrGlobalArgs;
  /** Structured logger for progress and diagnostics. */
  logger: MethodLogger;
  /** Persist a structured resource under one of the model's specs. */
  writeResource: (
    spec: string,
    instance: string,
    data: Record<string, unknown>,
  ) => Promise<DataHandle>;
}
