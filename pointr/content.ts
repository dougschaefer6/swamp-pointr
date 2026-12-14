import { z } from "npm:zod@4.3.6";
import {
  clientPath,
  decodeJwtClaims,
  describeShape,
  type Feature,
  featureSlug,
  featuresOf,
  featureType,
  getToken,
  grantType,
  type MethodContext,
  type PointrGlobalArgs,
  PointrGlobalArgsSchema,
  pointrRequest,
  prop,
  scopePath,
  ScopeSchema,
  singleFeature,
  slugify,
  StageSchema,
} from "./_client.ts";

/** Compact POI record kept in the index (and consumed by matchResources). */
const PoiSummarySchema = z.object({
  fid: z.string(),
  eid: z.string().nullable(),
  name: z.string().nullable(),
  type: z.string().nullable(),
  sid: z.string().nullable(),
  bid: z.string().nullable(),
  lvl: z.union([z.number(), z.string()]).nullable(),
  centroid: z.tuple([z.number(), z.number()]).nullable(),
});

type PoiSummary = z.infer<typeof PoiSummarySchema>;

/**
 * A GeoJSON position cut to [x, y], or null unless both are finite numbers.
 * Pointr can return 3-D positions; the z value is dropped.
 */
function position2d(p: unknown): [number, number] | null {
  if (!Array.isArray(p) || p.length < 2) return null;
  const [x, y] = p;
  return typeof x === "number" && typeof y === "number" &&
      Number.isFinite(x) && Number.isFinite(y)
    ? [x, y]
    : null;
}

/**
 * Rough centroid (mean of outer-ring vertices) for Point/Polygon/MultiPolygon,
 * always two-dimensional. Returns null for any other geometry or for a ring
 * with a malformed vertex.
 */
export function centroidOf(geometry: unknown): [number, number] | null {
  if (!geometry || typeof geometry !== "object") return null;
  const g = geometry as { type?: string; coordinates?: unknown };
  let ring: unknown = null;
  if (g.type === "Point") return position2d(g.coordinates);
  if (g.type === "Polygon" && Array.isArray(g.coordinates)) {
    ring = g.coordinates[0];
  }
  if (g.type === "MultiPolygon" && Array.isArray(g.coordinates)) {
    const first = g.coordinates[0];
    ring = Array.isArray(first) ? first[0] : null;
  }
  if (!Array.isArray(ring) || ring.length === 0) return null;
  let x = 0, y = 0;
  for (const raw of ring) {
    const p = position2d(raw);
    if (!p) return null;
    x += p[0];
    y += p[1];
  }
  return [x / ring.length, y / ring.length];
}

/** Key names whose values are credentials and never stored. */
const SECRET_KEY =
  /secret|token|password|passwd|pwd|passphrase|passcode|authorization|api[-_]?key|(signing|hmac|shared|private|encryption|subscription)[-_]?key|service[-_]?account[-_]?key|header.*value|signature|credential|cookie/i;

/** Short key names that are credentials only as the whole key (a scalar value). */
const SECRET_EXACT_KEY = /^(auth|pin)$/i;

/**
 * Key names that describe a credential rather than hold one: a whole word
 * `Count` or `Algorithm` at the end (tokenCount, token_count,
 * signatureAlgorithm). `secretAccount` does not qualify.
 */
const DESCRIPTIVE_KEY = /(?:^|[_-])(?:count|algorithm)$/i;

/** The camelCase form of {@link DESCRIPTIVE_KEY}; case-sensitive on purpose. */
const DESCRIPTIVE_CAMEL_KEY = /[a-z0-9](?:Count|Algorithm)$/;

/** Whether a key only describes a credential (tokenCount, signature_algorithm). */
function isDescriptiveKey(k: string): boolean {
  return DESCRIPTIVE_KEY.test(k) || DESCRIPTIVE_CAMEL_KEY.test(k);
}

/**
 * Key names that hold HTTP headers: any key ending in `header` or `headers`
 * (headers, requestHeaders, customHeaders, httpHeaders, rawHeaders...). Every
 * value inside is redacted, whether a map, a list of pairs, or a raw string.
 */
const HEADERS_KEY = /headers?$/i;

/** Names in a `{name, value}` or `{key, value}` pair whose value is redacted. */
const SECRET_PAIR_NAME =
  /^x-|auth|api[-_]?key|secret|token|shared|signature|password|passwd|passphrase|passcode|pwd|cookie|session|credential|(?:^|[-_ .])(?:key|sig|pass|pin)$/i;

/** camelCase pair names ending in `Key` (signingKey); case-sensitive on purpose. */
const SECRET_PAIR_CAMEL = /[a-z0-9]Key$/;

/**
 * Query, fragment and form parameters that carry a signature or credential,
 * at the start of a string (a form body) or after `?`, `&`, `#` or `;`.
 */
const SECRET_QUERY_RE =
  /((?:^|[?&#;])(?:sig|signature|token|access_token|refresh_token|id_token|code|key|apikey|api_key|secret|client_secret|password|x-amz-signature|x-amz-credential|x-amz-security-token|se|sv|sp)=)[^&#\s"']*/gi;

/**
 * Webhook URL formats whose path itself is the secret: Slack (services,
 * workflows and triggers), Microsoft Teams / Office 365 connectors, Zapier
 * catch hooks and Discord. The host and the fixed prefix stay readable; the
 * rest of the path is redacted. The lookbehinds stop the unanchored runs from
 * restarting at every character, which kept this linear on long tokens.
 */
const HOOK_PATH_RE =
  /((?:(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*:\\?\/\\?\/)?(?:hooks\.slack\.com\\?\/(?:services|workflows|triggers)|(?<![a-z0-9.-])[a-z0-9.-]*webhook\.office\.com\\?\/webhookb2|outlook\.office(?:365)?\.com\\?\/webhook(?:b2)?|hooks\.zapier\.com\\?\/hooks\\?\/catch|(?:discord|discordapp)\.com\\?\/api\\?\/webhooks))\\?\/[^\s"'?#]*/gi;

/** URL user-info (`scheme://user:pass@`), anchored so a long run is linear. */
const USERINFO_RE = /(?<![a-z0-9+.-])([a-z][a-z0-9+.-]*:\/\/)[^/\s@?#"']+@/gi;

/**
 * User-info without a scheme (`user:pass@host.example`). The lookbehind
 * anchors the run so a long token is scanned once. `mailto:`, `sip:`,
 * `sips:`, `tel:` and `xmpp:` addresses are not user-info and are kept.
 */
const BARE_USERINFO_RE =
  /(?<![A-Za-z0-9._%+-])(?!(?:mailto|sips?|tel|xmpp):)[A-Za-z0-9._%+-]+:[^\s/@:"']+@(?=[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/gi;

/**
 * A secret-named field in JSON text that did not parse (a truncated or
 * embedded body): `"secret": "..."`. Key length is bounded, so it stays linear.
 */
const JSON_TEXT_SECRET_RE =
  /("[^"\\]{0,64}?(?:secret|token|password|passwd|pwd|passphrase|passcode|authorization|api[-_]?key|signature|credential|cookie)[^"\\]{0,64}"\s*:\s*")(?:[^"\\]|\\.)*/gi;

/**
 * `Bearer`, `Basic` or `Token` (any case), optionally after an
 * `Authorization:` or `Proxy-Authorization:` header name, and the word after.
 */
const AUTH_SCHEME_RE =
  /\b((?:proxy-)?authorization\s*:\s*)?(bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{4,})/gi;

/**
 * `Digest` (any case), optionally after an `Authorization:` or
 * `Proxy-Authorization:` header name, and the rest of its line.
 */
const DIGEST_RE = /\b((?:proxy-)?authorization\s*:\s*)?(digest)\s+([^\r\n]*)/gi;

/** One `name=value` or `name="value"` Digest parameter. */
const DIGEST_PARAM_RE =
  /(?<![A-Za-z0-9_-])([A-Za-z0-9_-]+)(\s*=\s*)("[^"\r\n]*"|[^\s,"]+)/g;

/** Digest parameters that carry no secret and stay readable. */
const DIGEST_PUBLIC_PARAMS = new Set(["realm", "algorithm", "qop"]);

/**
 * Words that may follow a scheme in prose ("Bearer token rejected", "Basic
 * setup"). Outside an Authorization header, only these are kept; any other
 * word after a scheme is treated as a credential.
 */
const SCHEME_PROSE_WORDS = new Set([
  "token",
  "tokens",
  "auth",
  "authentication",
  "realm",
  "scheme",
  "header",
  "credentials",
  "setup",
  "refresh",
  "rejected",
  "expired",
  "missing",
  "invalid",
  "required",
]);

/** Whether the word after a scheme is a credential in this position. */
function isSchemeCredential(header: string | undefined, word: string): boolean {
  return Boolean(header) || !SCHEME_PROSE_WORDS.has(word.toLowerCase());
}

/** Replacement for {@link AUTH_SCHEME_RE}. */
function redactScheme(
  match: string,
  header: string | undefined,
  scheme: string,
  word: string,
): string {
  return isSchemeCredential(header, word)
    ? `${header ?? ""}${scheme} ${REDACTED}`
    : match;
}

/**
 * Replacement for {@link DIGEST_RE}: with parameters, every value except
 * realm, algorithm and qop is redacted; without, the next word follows the
 * same prose rule as the other schemes.
 */
function redactDigest(
  match: string,
  header: string | undefined,
  scheme: string,
  rest: string,
): string {
  if (rest.includes("=")) {
    const params = rest.replace(
      DIGEST_PARAM_RE,
      (p: string, name: string, eq: string, value: string) =>
        DIGEST_PUBLIC_PARAMS.has(name.toLowerCase())
          ? p
          : `${name}${eq}${value.startsWith('"') ? `"${REDACTED}"` : REDACTED}`,
    );
    return `${header ?? ""}${scheme} ${params}`;
  }
  const word = /^[A-Za-z0-9._~+/=-]{4,}/.exec(rest)?.[0];
  if (!word || !isSchemeCredential(header, word)) return match;
  return `${header ?? ""}${scheme} ${REDACTED}${rest.slice(word.length)}`;
}

/** Strings longer than this are replaced whole instead of scanned. */
export const MAX_REDACT_SCAN_CHARS = 256 * 1024;

/** Replacement for every redacted value. */
export const REDACTED = "[redacted]";

/** Marker for a JSON string too deeply nested to parse or walk safely. */
const UNSCANNABLE = (length: number) =>
  `[redacted: ${length}-character value could not be parsed safely for redaction]`;

/**
 * Redact credentials inside a free-text value. A string over
 * {@link MAX_REDACT_SCAN_CHARS} is replaced whole with a marker. JSON held in
 * a string is parsed, redacted recursively and re-serialised; JSON that fails
 * with anything but a SyntaxError (deep nesting), or cannot be walked, is
 * replaced whole. Otherwise: URL user-info with or without a scheme (mailto,
 * sip, sips, tel and xmpp addresses kept); secret query, fragment and form
 * parameters; secret-named fields in unparseable JSON text (descriptive
 * Count/Algorithm keys kept); Slack, Teams/Office, Zapier and Discord webhook
 * paths, also JSON-escaped; the word after `Bearer`, `Basic` or `Token`
 * (always after an `Authorization:`/`Proxy-Authorization:` header name,
 * elsewhere unless it is an allowlisted prose word); and every `Digest`
 * parameter value except realm, algorithm and qop.
 */
function redactString(value: string): string {
  if (value.length > MAX_REDACT_SCAN_CHARS) {
    return `[redacted: ${value.length}-character value exceeds the ${MAX_REDACT_SCAN_CHARS}-character redaction scan limit]`;
  }
  const trimmed = value.trim();
  if (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    let parsed: unknown;
    let isJson = true;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      // A SyntaxError means plain text: fall through to the text rules. Any
      // other failure (a RangeError on deep nesting) cannot be inspected
      // safely, so the whole value is withheld.
      if (!(err instanceof SyntaxError)) return UNSCANNABLE(value.length);
      isJson = false;
    }
    if (isJson) {
      try {
        return JSON.stringify(redactSecrets(parsed));
      } catch {
        return UNSCANNABLE(value.length);
      }
    }
  }
  return value
    .replace(USERINFO_RE, "$1")
    .replace(BARE_USERINFO_RE, "")
    .replace(HOOK_PATH_RE, `$1/${REDACTED}`)
    .replace(SECRET_QUERY_RE, `$1${REDACTED}`)
    .replace(
      JSON_TEXT_SECRET_RE,
      (m: string, keyPart: string) =>
        isDescriptiveKey(keyPart.slice(1, keyPart.indexOf('"', 1)))
          ? m
          : `${keyPart}${REDACTED}`,
    )
    .replace(DIGEST_RE, redactDigest)
    .replace(AUTH_SCHEME_RE, redactScheme);
}

/** The field holding a pair's value (`value`, `Value`...), if the object is a pair. */
function pairValueKey(o: Record<string, unknown>): string | undefined {
  return Object.keys(o).find((k) => /^value$/i.test(k));
}

/** The name of a `{name|key, value}` pair (any case), or null. */
function pairNameOf(o: Record<string, unknown>): string | null {
  if (pairValueKey(o) === undefined) return null;
  for (const [k, v] of Object.entries(o)) {
    if (/^(name|key)$/i.test(k) && typeof v === "string") return v;
  }
  return null;
}

/**
 * Redact every scalar leaf of a header collection. Only in pair form (an
 * object that also has a `value`) are `name`, `key`, `header` and
 * `headerName` kept, so a header map whose header is called `Key` or `Name`
 * still loses its value.
 */
function redactHeaders(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redactHeaders);
  if (value && typeof value === "object") {
    const o = value as Record<string, unknown>;
    const isPair = pairValueKey(o) !== undefined;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(o)) {
      out[k] = isPair && /^(name|key|headerName|header)$/i.test(k) &&
          typeof v === "string"
        ? v
        : redactHeaders(v);
    }
    return out;
  }
  // Flags such as showHeader: true carry no secret.
  return value === null || value === undefined || typeof value === "boolean"
    ? value
    : REDACTED;
}

/**
 * Recursively redact credentials from a webhook configuration or delivery.
 * Covered: values under secret-looking keys (except whole-word descriptive
 * ones such as tokenCount or signatureAlgorithm); every value under a key
 * ending in `header`/`headers`; the value of a `{name|key, value}` pair (any
 * case) whose name looks like a header or credential; and, in every string,
 * JSON bodies (parsed and redacted; unparseable-by-depth bodies withheld
 * whole), URL user-info, secret query, fragment and form parameters,
 * secret-named fields in JSON text, Slack/Teams/Zapier/Discord webhook paths,
 * `Bearer`/`Basic`/`Token` credentials (always after an Authorization header
 * name, elsewhere unless the next word is an allowlisted prose word), and
 * `Digest` parameter values other than realm, algorithm and qop. Strings over
 * 256 KB are replaced whole. See the README's "Webhook redaction" section.
 */
export function redactSecrets(value: unknown): unknown {
  if (typeof value === "string") return redactString(value);
  if (Array.isArray(value)) return value.map(redactSecrets);
  if (!value || typeof value !== "object") return value;
  const o = value as Record<string, unknown>;
  const pairName = pairNameOf(o);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(o)) {
    if (isDescriptiveKey(k)) {
      out[k] = redactSecrets(v);
    } else if (
      SECRET_EXACT_KEY.test(k) && v !== null && typeof v === "object"
    ) {
      // An `auth` object ({scheme, token}) is walked so its scheme stays
      // readable; a scalar `auth` or `pin` is redacted below.
      out[k] = redactSecrets(v);
    } else if (SECRET_KEY.test(k) || SECRET_EXACT_KEY.test(k)) {
      out[k] = v === null || v === undefined || v === "" ? v : REDACTED;
    } else if (HEADERS_KEY.test(k)) {
      out[k] = redactHeaders(v);
    } else if (
      /^value$/i.test(k) && pairName !== null &&
      (SECRET_PAIR_NAME.test(pairName) || SECRET_PAIR_CAMEL.test(pairName))
    ) {
      out[k] = REDACTED;
    } else {
      out[k] = redactSecrets(v);
    }
  }
  return out;
}

/**
 * The array of records in a list response: a bare array, or an array under
 * one of `keys` (directly or inside `result`). Throws on anything else.
 */
function listOf(body: unknown, keys: string[], what: string): unknown[] {
  if (Array.isArray(body)) return body;
  if (body && typeof body === "object") {
    const b = body as Record<string, unknown>;
    for (const k of keys) if (Array.isArray(b[k])) return b[k] as unknown[];
    if (b.result !== undefined) return listOf(b.result, keys, what);
  }
  throw new Error(
    `Unrecognised Pointr ${what} response: expected an array, got ${
      describeShape(body)
    }`,
  );
}

function summarize(f: Feature): PoiSummary {
  const str = (k: string) => {
    const v = prop(f, k);
    return v === undefined || v === null || v === "" ? null : String(v);
  };
  const lvl = prop(f, "lvl");
  return {
    fid: String(prop(f, "fid") ?? ""),
    eid: str("eid"),
    name: str("name"),
    type: featureType(f) ?? null,
    sid: str("sid"),
    bid: str("bid"),
    lvl: typeof lvl === "number" || typeof lvl === "string" ? lvl : null,
    centroid: centroidOf(f.geometry),
  };
}

const CheckAuthArgs = z.object({});

/** Methods that write draft content or publish, and so need an editor credential. */
const WRITE_METHODS = ["upsertFeatures", "setExternalIds", "publishSite"];

/**
 * Policy pre-flight for the write methods: an https baseUrl, a client
 * identifier, and a username + password (the password grant), since a
 * license-key (Sdk) token cannot edit draft content or publish.
 */
export function writeCredentialErrors(g: Partial<PointrGlobalArgs>): string[] {
  const errors: string[] = [];
  if (!g.baseUrl) errors.push("baseUrl is empty");
  else if (!/^https:\/\//i.test(g.baseUrl)) {
    errors.push("baseUrl must start with https://");
  }
  if (!g.clientIdentifier) errors.push("clientIdentifier is empty");
  if (!g.username || !g.password) {
    errors.push(
      "username and password are required: draft edits and publishing need the password grant of a Pointr Cloud user with Editor or Admin rights; a license-key (Sdk) token is read-only",
    );
  }
  return errors;
}

const ListSitesArgs = z.object({
  stage: StageSchema.default("published").describe(
    "published (what kiosks see) or draft",
  ),
});

const ListPoisArgs = ScopeSchema.extend({
  stage: StageSchema.default("published").describe(
    "published reads are site-scoped only; draft supports building and level scope",
  ),
  type: z.string().optional().describe(
    "Only keep POIs whose type (mainType, mainType/subType or typeCode) starts with this",
  ),
  writeEach: z.boolean().default(false).describe(
    "Also write one `poi` resource per POI with full geometry (the index is always written)",
  ),
});

const GetFeatureArgs = z.object({
  fid: z.string().min(1).describe("Feature identifier (fid)"),
});

const VersionsArgs = z.object({
  siteId: z.string().optional().describe(
    "Also read per-site content versions for this site",
  ),
});

const UpsertFeaturesArgs = ScopeSchema.extend({
  features: z.array(z.record(z.string(), z.unknown())).min(1).describe(
    "GeoJSON features to add or update (each needs properties.fid)",
  ),
  dryRun: z.boolean().default(true).describe(
    "Plan only: read the scope and report creates vs updates without writing (default true)",
  ),
});

const SetExternalIdsArgs = z.object({
  assignments: z.array(z.object({
    fid: z.string().min(1),
    eid: z.string().min(1).max(40).nullable().describe(
      "External id (1-40 chars), or null to clear",
    ),
  })).describe(
    "fid → eid assignments, e.g. matchResources' proposals; empty is a no-op",
  ),
  dryRun: z.boolean().default(true).describe(
    "Plan only: read each feature and report before/after without writing (default true)",
  ),
});

const PublishSiteArgs = z.object({
  siteId: z.string().min(1).describe("Site identifier (sid) to publish"),
  dryRun: z.boolean().default(true).describe(
    "Report the site's current publish status without publishing (default true)",
  ),
  waitSeconds: z.number().int().min(0).max(900).default(180).describe(
    "Poll the publish status for up to this long",
  ),
});

const ListWebhooksArgs = z.object({
  pageSize: z.number().int().positive().max(200).default(50).describe(
    "Recent deliveries to read",
  ),
});

/** A room, desk or other bookable resource from any system. */
const ResourceRecordSchema = z.object({
  id: z.string().min(1).describe("The resource's id in its own system"),
  name: z.string().nullable().optional().describe("Display name"),
  email: z.string().nullable().optional().describe(
    "Mailbox address, when the resource has one (room mailboxes do)",
  ),
});

const MatchResourcesArgs = z.object({
  pois: z.array(z.record(z.string(), z.unknown())).describe(
    "POI summaries, normally the `pois` array of a `poiIndex` resource via CEL",
  ),
  resources: z.array(ResourceRecordSchema).describe(
    "Resources to pair ({id, name?, email?}) from any room or booking system, mapped into this shape with CEL",
  ),
  label: z.string().default("default").describe(
    "Instance name for the resourceLinks resource (e.g. the building)",
  ),
  overrides: z.array(z.object({
    resourceId: z.string(),
    fid: z.string(),
  })).default([]).describe(
    "Explicit resource → POI pairs that win over matching",
  ),
});

/** Normalize a room name for matching: lowercase, drop punctuation and filler words. */
export function normalizeRoomName(s: string): string {
  return s.toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .replace(/\b(room|rm|conf|conference|the|office)\b/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/** One resource ↔ POI pairing. */
interface ResourceMatch {
  resourceId: string;
  resourceName: string | null;
  fid: string;
  poiName: string | null;
  currentEid: string | null;
  method: "eid" | "override" | "name" | "email";
}

/** A resource to pair, as {@link matchResources} accepts it. */
export type ResourceRecord = z.infer<typeof ResourceRecordSchema>;

/**
 * Pair resources from any system with Pointr POIs. Order of precedence:
 * explicit override, POI `eid` already equal to the resource id, exact
 * normalized-name match, then the mailbox local part matching a POI name.
 * Each POI pairs with at most one resource, and when the same resource id
 * appears more than once the last record wins.
 */
export function matchResources(
  pois: PoiSummary[],
  resources: ResourceRecord[],
  overrides: { resourceId: string; fid: string }[] = [],
) {
  const byFid = new Map(pois.map((p) => [p.fid, p]));
  const used = new Set<string>();
  const matches: ResourceMatch[] = [];
  const unmatched: { resourceId: string; resourceName: string | null }[] = [];
  const ambiguous: {
    resourceId: string;
    resourceName: string | null;
    candidates: string[];
  }[] = [];

  const take = (
    r: { id: string; name: string | null },
    p: PoiSummary,
    method: ResourceMatch["method"],
  ) => {
    used.add(p.fid);
    matches.push({
      resourceId: r.id,
      resourceName: r.name,
      fid: p.fid,
      poiName: p.name,
      currentEid: p.eid,
      method,
    });
  };

  // Sources that key their records by name leave a stale copy behind when a
  // room is renamed; the later record wins per id.
  const latest = new Map<string, ResourceRecord>();
  for (const r of resources) latest.set(r.id, r);
  const rs = [...latest.values()].map((r) => ({
    id: r.id,
    name: r.name || null,
    email: r.email || null,
  }));

  const pending: typeof rs = [];
  for (const r of rs) {
    const o = overrides.find((x) => x.resourceId === r.id);
    const op = o ? byFid.get(o.fid) : undefined;
    if (op && !used.has(op.fid)) {
      take(r, op, "override");
      continue;
    }
    const byEid = pois.find((p) => p.eid === r.id && !used.has(p.fid));
    if (byEid) {
      take(r, byEid, "eid");
      continue;
    }
    pending.push(r);
  }

  for (const r of pending) {
    const keys = ([
      ["name", r.name],
      ["email", r.email?.split("@")[0]?.replace(/[._-]+/g, " ")],
    ] as const)
      .map(([m, k]) => [m, k ? normalizeRoomName(k) : ""] as const)
      .filter(([, k]) => k.length > 0);
    let found: PoiSummary | undefined;
    let method: ResourceMatch["method"] = "name";
    for (const [m, k] of keys) {
      const cands = pois.filter((p) =>
        !used.has(p.fid) && p.name && normalizeRoomName(p.name) === k
      );
      if (cands.length === 1) {
        found = cands[0];
        method = m;
        break;
      }
      if (cands.length > 1) {
        ambiguous.push({
          resourceId: r.id,
          resourceName: r.name,
          candidates: cands.map((c) => c.fid),
        });
        found = undefined;
        break;
      }
    }
    if (found) take(r, found, method);
    else if (!ambiguous.some((a) => a.resourceId === r.id)) {
      unmatched.push({ resourceId: r.id, resourceName: r.name });
    }
  }

  // Pointr fid -> resource id, for an app or card that keeps its own links.
  const links: Record<string, string> = {};
  for (const m of [...matches].sort((a, b) => a.fid.localeCompare(b.fid))) {
    links[m.fid] = m.resourceId;
  }
  const proposedExternalIds = matches
    .filter((m) => m.currentEid !== m.resourceId)
    .map((m) => ({ fid: m.fid, eid: m.resourceId }));
  return {
    matches,
    unmatched,
    ambiguous,
    links,
    linksJson: JSON.stringify(links),
    proposedExternalIds,
  };
}

/**
 * Timing knobs. `publishPollMs` is the pause between publish-status polls;
 * tests shorten it so the apply path runs without real waits.
 */
export const timing = { publishPollMs: 5000 };

/**
 * `@dougschaefer/pointr-content` model: the Pointr Cloud content service
 * (sites, buildings, levels, POIs and other GeoJSON features), publishing,
 * webhook visibility, and pairing POIs with resources from other systems.
 *
 * Reads default to **published** content, which is what the Web SDK and kiosk
 * maps render. Writes (`upsertFeatures`, `setExternalIds`, `publishSite`) are
 * dry-run by default and need a Pointr Cloud user with Editor or Admin rights;
 * a license-key (client-credentials) token is expected to be read-only.
 *
 * Resource pairing: `matchResources` pairs rooms, desks or other resources
 * from any booking or directory system with POIs. It returns the pairs as a
 * `links` map (fid -> resource id) for an app that keeps its own links, and as
 * `proposedExternalIds` for `setExternalIds`, which stores each resource id
 * on its POI so any Pointr client can read it.
 */
export const model = {
  type: "@dougschaefer/pointr-content",
  version: "2026.12.14.2",
  upgrades: [
    {
      toVersion: "2026.12.14.1",
      description: "Hardening. " +
        "New global argument maxRetries (default 3): 429 is retried for every verb and 5xx for GET and PUT, honouring Retry-After up to 60 seconds. " +
        "A policy check, writeCredentials, now runs before upsertFeatures, setExternalIds and publishSite and fails unless baseUrl is https, clientIdentifier is set and username + password are configured. " +
        "listWebhooks redacts credentials recursively in configurations and deliveries. " +
        "setExternalIds records applied or failed per item, writes the changeSet, then throws when any item failed; changeSet gains failed. " +
        "Unrecognised response envelopes now fail instead of reading as empty, centroids are always two-dimensional, and network errors carry the error message. " +
        "Also documentation, license metadata and test fixtures.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.14.2",
      description:
        "Wider webhook redaction (see the README's Webhook redaction section). " +
        "Header collections: every key ending in header or headers (customHeaders, httpHeaders, additionalHeaders, rawHeaders), as a map, pair list or raw string; a map loses its values even for headers named Key or Name, and booleans are kept. " +
        "Keys: signing, HMAC, shared, private, encryption, subscription and service account keys, passphrase, passcode and pwd, and a scalar auth or pin; descriptive keys ending in the whole word Count or Algorithm (tokenCount, signatureAlgorithm) are no longer redacted. " +
        "Pairs: the value of any name/value pair (any case) whose name looks like a header or credential. " +
        "Strings: JSON bodies are parsed, redacted and re-serialised, and withheld whole when too deeply nested to parse safely; secret fields in unparseable JSON text; client_secret, password, refresh_token, id_token and X-Amz-Security-Token parameters, also in fragments and form bodies; user-info with or without a scheme (mailto, sip, tel and xmpp kept); Slack services/workflows/triggers, Teams/Office, Zapier and Discord webhook paths, also JSON-escaped. " +
        "Auth schemes: the word after Bearer, Basic or Token (any case) is always redacted after an Authorization or Proxy-Authorization header name and elsewhere unless it is an allowlisted prose word; every Digest parameter except realm, algorithm and qop is redacted. " +
        "Every free-text rule is linear and strings over 256 KB are replaced whole. No change to arguments or resource schemas.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  globalArguments: PointrGlobalArgsSchema,
  checks: {
    writeCredentials: {
      description:
        "Confirm the write methods have an https baseUrl, a client identifier, and a username + password (the password grant an editor needs)",
      labels: ["policy"],
      appliesTo: WRITE_METHODS,
      execute: (
        context: { globalArgs: Record<string, unknown> },
      ): Promise<{ pass: boolean; errors?: string[] }> => {
        // Read the raw values so a missing field reads as missing.
        const errors = writeCredentialErrors(
          context.globalArgs as Partial<PointrGlobalArgs>,
        );
        return Promise.resolve(
          errors.length > 0 ? { pass: false, errors } : { pass: true },
        );
      },
    },
  },
  resources: {
    authCheck: {
      description:
        "Result of a token exchange: grant used, roles, permissions and expiry from the JWT claims (never the token)",
      schema: z.object({
        grant: z.string(),
        roles: z.array(z.string()),
        clientIdentifiers: z.array(z.string()),
        permissionCount: z.number(),
        permissions: z.array(z.unknown()),
        expiresAt: z.string().nullable(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
    site: {
      description:
        "One site with its buildings and levels (from the outline FeatureCollection)",
      schema: z.object({
        sid: z.string(),
        name: z.string().nullable(),
        eid: z.string().nullable(),
        stage: z.string(),
        buildings: z.array(z.object({
          bid: z.string(),
          name: z.string().nullable(),
          eid: z.string().nullable(),
          levels: z.array(z.object({
            fid: z.string().nullable(),
            lvl: z.union([z.number(), z.string()]).nullable(),
            name: z.string().nullable(),
            shortName: z.string().nullable(),
            isDefault: z.boolean().nullable(),
          })),
        })),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
    siteIndex: {
      description: "All sites on the client: ids, names, building counts",
      schema: z.object({
        stage: z.string(),
        count: z.number(),
        sites: z.array(z.object({
          sid: z.string(),
          name: z.string().nullable(),
          buildingCount: z.number(),
        })),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
    poi: {
      description: "One POI with full GeoJSON geometry and properties",
      schema: z.object({
        fid: z.string(),
        stage: z.string(),
        feature: z.unknown(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 5,
    },
    poiIndex: {
      description:
        "Compact POI list for a scope (fid, eid, name, type, building, level, centroid); the input for matchResources",
      schema: z.object({
        stage: z.string(),
        scope: z.record(z.string(), z.unknown()),
        typeFilter: z.string().nullable(),
        count: z.number(),
        withExternalId: z.number(),
        typeCounts: z.record(z.string(), z.number()),
        pois: z.array(PoiSummarySchema),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
    feature: {
      description: "One draft feature read by fid",
      schema: z.object({
        fid: z.string(),
        feature: z.unknown(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
    versions: {
      description:
        "Published content version stamps (epoch ints) for the client and optionally one site: cheap change detection",
      schema: z.object({
        client: z.unknown(),
        site: z.unknown().nullable(),
        siteId: z.string().nullable(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 20,
    },
    changeSet: {
      description:
        "Planned or applied feature changes: before, after, whether anything was written, and how many items failed",
      schema: z.object({
        operation: z.string(),
        dryRun: z.boolean(),
        applied: z.boolean(),
        creates: z.number(),
        updates: z.number(),
        failed: z.number().default(0),
        items: z.array(z.unknown()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 20,
    },
    publishStatus: {
      description:
        "Publish status of one site, before and (when not a dry run) after publishing",
      schema: z.object({
        siteId: z.string(),
        dryRun: z.boolean(),
        before: z.unknown(),
        after: z.unknown().nullable(),
        status: z.string().nullable(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 20,
    },
    webhooks: {
      description:
        "Content webhook configurations and recent deliveries, with credentials, header values and URL signatures redacted",
      schema: z.object({
        configurations: z.array(z.unknown()),
        deliveries: z.array(z.unknown()),
        totalDeliveries: z.number().nullable(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 10,
    },
    resourceLinks: {
      description:
        "Resource ↔ POI pairing: matches, unmatched and ambiguous resources, the fid → resource id links, and proposed eid assignments",
      schema: z.object({
        label: z.string(),
        matched: z.number(),
        matches: z.array(z.unknown()),
        unmatched: z.array(z.unknown()),
        ambiguous: z.array(z.unknown()),
        links: z.record(z.string(), z.string()),
        linksJson: z.string(),
        proposedExternalIds: z.array(z.object({
          fid: z.string(),
          eid: z.string(),
        })),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "infinite",
      garbageCollection: 20,
    },
  },
  methods: {
    checkAuth: {
      description:
        "Exchange the configured credentials for a token and record its grant, roles, permissions and expiry (never the token). Answers whether this credential can edit and publish.",
      arguments: CheckAuthArgs,
      execute: async (
        _args: z.infer<typeof CheckAuthArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        const grant = grantType(g);
        context.logger.info(
          "Checking Pointr credentials via the {grant} grant",
          {
            grant,
          },
        );
        const claims = decodeJwtClaims(await getToken(g));
        const arr = (v: unknown) =>
          Array.isArray(v) ? v.map(String) : v === undefined ? [] : [String(v)];
        const roles = arr(
          claims.roles ?? claims.role ??
            claims[
              "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"
            ],
        );
        const permissions = Array.isArray(claims.permissions)
          ? claims.permissions
          : [];
        const exp = typeof claims.exp === "number"
          ? new Date(claims.exp * 1000).toISOString()
          : null;
        const handle = await context.writeResource(
          "authCheck",
          `${grant}-grant`,
          {
            grant,
            roles,
            clientIdentifiers: arr(claims.clientIdentifiers),
            permissionCount: permissions.length,
            permissions,
            expiresAt: exp,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info(
          "Token OK via {grant}: roles {roles}, {count} permissions, expires {exp}",
          {
            grant,
            roles: roles.join(",") || "(none)",
            count: permissions.length,
            exp,
          },
        );
        return { dataHandles: [handle] };
      },
    },

    listSites: {
      description:
        "List sites with their buildings and levels. Writes one `site` resource per site and a `siteIndex`.",
      arguments: ListSitesArgs,
      execute: async (
        args: z.infer<typeof ListSitesArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        context.logger.info("Listing {stage} sites", { stage: args.stage });
        const base = clientPath(g, args.stage);
        let feats = featuresOf(await pointrRequest(g, `${base}/sites`));
        // Published /sites returns site outlines only; buildings and levels
        // come from /buildings. Draft /sites returns all outlines together.
        if (args.stage === "published") {
          feats = feats.concat(
            featuresOf(await pointrRequest(g, `${base}/buildings`)),
          );
        }
        const capturedAt = new Date().toISOString();
        const str = (f: Feature, k: string) => {
          const v = prop(f, k);
          return v === undefined || v === null || v === "" ? null : String(v);
        };
        const kind = (f: Feature) => featureType(f)?.split("/")[0] ?? "";
        const sites = feats.filter((f) => kind(f) === "site-outline");
        const buildings = feats.filter((f) => kind(f) === "building-outline");
        const levels = feats.filter((f) => kind(f) === "level-outline");
        const handles = [];
        const index = [];
        for (const s of sites) {
          const sid = str(s, "fid") ?? "";
          const bs = buildings.filter((b) => str(b, "sid") === sid).map((b) => {
            const bid = str(b, "fid") ?? "";
            return {
              bid,
              name: str(b, "name"),
              eid: str(b, "eid"),
              levels: levels.filter((l) => str(l, "bid") === bid).map((l) => ({
                fid: str(l, "fid"),
                lvl: (prop(l, "lvl") as number | string | undefined) ?? null,
                name: str(l, "name"),
                shortName: str(l, "shortName"),
                isDefault: typeof prop(l, "isDefault") === "boolean"
                  ? prop(l, "isDefault") as boolean
                  : null,
              })).sort((a, b) => Number(a.lvl ?? 0) - Number(b.lvl ?? 0)),
            };
          });
          const name = str(s, "name");
          handles.push(
            await context.writeResource(
              "site",
              `${slugify(name ?? "site").slice(0, 48)}-${sid.slice(0, 8)}`,
              {
                sid,
                name,
                eid: str(s, "eid"),
                stage: args.stage,
                buildings: bs,
                capturedAt,
              },
            ),
          );
          index.push({ sid, name, buildingCount: bs.length });
        }
        handles.push(
          await context.writeResource("siteIndex", args.stage, {
            stage: args.stage,
            count: index.length,
            sites: index,
            capturedAt,
          }),
        );
        context.logger.info("Listed {count} {stage} sites ({b} buildings)", {
          count: index.length,
          stage: args.stage,
          b: buildings.length,
        });
        return { dataHandles: handles };
      },
    },

    listPois: {
      description:
        "List POIs in a site, building or level scope. Always writes a compact `poiIndex`; writeEach adds one `poi` per feature.",
      arguments: ListPoisArgs,
      execute: async (
        args: z.infer<typeof ListPoisArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        context.logger.info("Listing {stage} POIs in site {sid}", {
          stage: args.stage,
          sid: args.siteId,
        });
        if (
          args.stage === "published" &&
          (args.buildingId || args.level !== undefined)
        ) {
          throw new Error(
            "Published POIs are site-scoped only; omit buildingId/level or use stage: draft",
          );
        }
        const scope = {
          siteId: args.siteId,
          buildingId: args.buildingId,
          level: args.level,
        };
        let feats = featuresOf(
          await pointrRequest(g, `${scopePath(g, args.stage, scope)}/pois`),
        );
        if (args.type) {
          const t = args.type;
          feats = feats.filter((f) => (featureType(f) ?? "").startsWith(t));
        }
        const capturedAt = new Date().toISOString();
        const pois = feats.map(summarize);
        const typeCounts: Record<string, number> = {};
        for (const p of pois) {
          const t = p.type ?? "unknown";
          typeCounts[t] = (typeCounts[t] ?? 0) + 1;
        }
        const handles = [];
        if (args.writeEach) {
          for (const f of feats) {
            handles.push(
              await context.writeResource("poi", featureSlug(f), {
                fid: String(prop(f, "fid") ?? ""),
                stage: args.stage,
                feature: f,
                capturedAt,
              }),
            );
          }
        }
        const label = [
          args.siteId.slice(0, 8),
          args.buildingId?.slice(0, 8),
          args.level,
        ]
          .filter((x) => x !== undefined).join("-");
        handles.push(
          await context.writeResource("poiIndex", `${args.stage}-${label}`, {
            stage: args.stage,
            scope,
            typeFilter: args.type ?? null,
            count: pois.length,
            withExternalId: pois.filter((p) => p.eid).length,
            typeCounts,
            pois,
            capturedAt,
          }),
        );
        context.logger.info(
          "Listed {count} {stage} POIs ({eid} with external ids)",
          {
            count: pois.length,
            stage: args.stage,
            eid: pois.filter((p) => p.eid).length,
          },
        );
        return { dataHandles: handles };
      },
    },

    getFeature: {
      description: "Read one draft feature by fid.",
      arguments: GetFeatureArgs,
      execute: async (
        args: z.infer<typeof GetFeatureArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        context.logger.info("Reading draft feature {fid}", { fid: args.fid });
        const body = await pointrRequest(
          g,
          `${clientPath(g, "draft")}/features/${encodeURIComponent(args.fid)}`,
        );
        const f = singleFeature(body);
        const handle = await context.writeResource(
          "feature",
          featureSlug(f),
          { fid: args.fid, feature: f, capturedAt: new Date().toISOString() },
        );
        context.logger.info("Read draft feature {fid} ({type})", {
          fid: args.fid,
          type: featureType(f) ?? "untyped",
        });
        return { dataHandles: [handle] };
      },
    },

    getVersions: {
      description:
        "Read published content version stamps for the client and optionally one site. Compare runs to detect map changes cheaply.",
      arguments: VersionsArgs,
      execute: async (
        args: z.infer<typeof VersionsArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        context.logger.info("Reading published version stamps{site}", {
          site: args.siteId ? ` for site ${args.siteId}` : "",
        });
        const base = clientPath(g, "published");
        const client = await pointrRequest(g, `${base}/versions`);
        const site = args.siteId
          ? await pointrRequest(
            g,
            `${base}/sites/${encodeURIComponent(args.siteId)}/versions`,
          )
          : null;
        const handle = await context.writeResource(
          "versions",
          args.siteId ? args.siteId.slice(0, 8) : "client",
          {
            client,
            site,
            siteId: args.siteId ?? null,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info("Read published version stamps", {});
        return { dataHandles: [handle] };
      },
    },

    upsertFeatures: {
      description:
        "Add or update draft features in a scope with PUT (never the destructive POST replace). Dry run by default: reports creates vs updates.",
      arguments: UpsertFeaturesArgs,
      execute: async (
        args: z.infer<typeof UpsertFeaturesArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        const scope = {
          siteId: args.siteId,
          buildingId: args.buildingId,
          level: args.level,
        };
        context.logger.info(
          "Upserting {n} draft features in site {sid} (dryRun {dryRun})",
          { n: args.features.length, sid: args.siteId, dryRun: args.dryRun },
        );
        const path = `${scopePath(g, "draft", scope)}/features`;
        for (const f of args.features) {
          const p = (f.properties ?? {}) as Record<string, unknown>;
          if (!p.fid) throw new Error("Every feature needs properties.fid");
          if (p.eid === "") {
            throw new Error(
              `Feature ${p.fid}: eid must be omitted or non-empty`,
            );
          }
        }
        const existing = new Map(
          featuresOf(await pointrRequest(g, path)).map((f) => [
            String(prop(f, "fid")),
            f,
          ]),
        );
        const items = args.features.map((f) => {
          const fid = String((f.properties as Record<string, unknown>).fid);
          return {
            fid,
            action: existing.has(fid) ? "update" : "create",
            before: existing.get(fid) ?? null,
            after: f,
          };
        });
        const creates = items.filter((i) => i.action === "create").length;
        if (!args.dryRun) {
          context.logger.info(
            "Writing {n} features to draft site {sid} ({creates} creates)",
            { n: items.length, sid: args.siteId, creates },
          );
          await pointrRequest(g, path, {
            method: "PUT",
            body: { type: "FeatureCollection", features: args.features },
          });
        }
        const handle = await context.writeResource(
          "changeSet",
          `upsert-${args.siteId.slice(0, 8)}`,
          {
            operation: "upsertFeatures",
            dryRun: args.dryRun,
            applied: !args.dryRun,
            creates,
            updates: items.length - creates,
            failed: 0,
            items,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info(
          "{mode}: {creates} creates, {updates} updates in draft (publish to make them visible)",
          {
            mode: args.dryRun ? "DRY RUN" : "Applied",
            creates,
            updates: items.length - creates,
          },
        );
        return { dataHandles: [handle] };
      },
    },

    setExternalIds: {
      description:
        "Set or clear the external id (eid) on draft features by fid, e.g. to the ids of rooms in a booking system. Dry run by default; refuses duplicate eids in one call.",
      arguments: SetExternalIdsArgs,
      execute: async (
        args: z.infer<typeof SetExternalIdsArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        const seen = new Set<string>();
        for (const a of args.assignments) {
          if (a.eid && seen.has(a.eid)) {
            throw new Error(`eid ${a.eid} assigned to more than one feature`);
          }
          if (a.eid) seen.add(a.eid);
        }
        context.logger.info(
          "Setting {n} external ids (dryRun {dryRun})",
          { n: args.assignments.length, dryRun: args.dryRun },
        );
        const items: Array<{
          fid: string;
          name: unknown;
          before: unknown;
          after: string | null;
          changed: boolean;
          status: "planned" | "unchanged" | "applied" | "failed";
          error: string | null;
        }> = [];
        for (const a of args.assignments) {
          const path = `${clientPath(g, "draft")}/features/${
            encodeURIComponent(a.fid)
          }`;
          // One failure must not hide what already changed: record every
          // item, write the changeSet, and only then report the failure.
          let name: unknown = null;
          let before: unknown = null;
          try {
            const f = singleFeature(await pointrRequest(g, path));
            name = prop(f, "name") ?? null;
            before = prop(f, "eid") ?? null;
            const props = { ...(f.properties ?? {}) } as Record<
              string,
              unknown
            >;
            if (a.eid === null) delete props.eid;
            else props.eid = a.eid;
            const changed = before !== a.eid;
            if (changed && !args.dryRun) {
              context.logger.info("Setting eid on {fid}: {before} -> {after}", {
                fid: a.fid,
                before,
                after: a.eid,
              });
              await pointrRequest(g, path, {
                method: "PUT",
                body: { ...f, properties: props },
              });
            }
            items.push({
              fid: a.fid,
              name,
              before,
              after: a.eid,
              changed,
              status: !changed
                ? "unchanged"
                : args.dryRun
                ? "planned"
                : "applied",
              error: null,
            });
          } catch (err) {
            const error = err instanceof Error ? err.message : String(err);
            context.logger.info("Could not set eid on {fid}: {error}", {
              fid: a.fid,
              error,
            });
            items.push({
              fid: a.fid,
              name,
              before,
              after: a.eid,
              changed: false,
              status: "failed",
              error,
            });
          }
        }
        const applied = items.filter((i) => i.status === "applied").length;
        const changed = items.filter((i) => i.changed).length;
        const failed = items.filter((i) => i.status === "failed");
        const handle = await context.writeResource(
          "changeSet",
          "external-ids",
          {
            operation: "setExternalIds",
            dryRun: args.dryRun,
            applied: applied > 0,
            creates: 0,
            updates: changed,
            failed: failed.length,
            items,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info(
          "{mode}: {changed} of {total} external ids change, {failed} failed (publish the site afterwards)",
          {
            mode: args.dryRun ? "DRY RUN" : "Applied",
            changed,
            total: items.length,
            failed: failed.length,
          },
        );
        if (failed.length > 0) {
          throw new Error(
            `setExternalIds: ${failed.length} of ${items.length} item(s) failed (${applied} applied); see the external-ids changeSet. First failure on ${
              failed[0].fid
            }: ${failed[0].error}`,
          );
        }
        return { dataHandles: [handle] };
      },
    },

    publishSite: {
      description:
        "Publish a site's draft content so SDKs and kiosks see it, then poll the status. Dry run by default (reads status only).",
      arguments: PublishSiteArgs,
      execute: async (
        args: z.infer<typeof PublishSiteArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        context.logger.info(
          "Checking publish status of site {sid} (dryRun {dryRun})",
          {
            sid: args.siteId,
            dryRun: args.dryRun,
          },
        );
        const base = `content/publisher/clients/${
          encodeURIComponent(g.clientIdentifier)
        }/sites/${encodeURIComponent(args.siteId)}`;
        const statusOf = (s: unknown) =>
          s && typeof s === "object" && "status" in s
            ? String((s as Record<string, unknown>).status)
            : null;
        const before = await pointrRequest(
          g,
          `${base}/publish-contents-status`,
        );
        let after: unknown = null;
        if (!args.dryRun) {
          context.logger.info("Publishing site {sid}", { sid: args.siteId });
          await pointrRequest(g, `${base}/publish-contents`, {
            method: "POST",
            body: {},
          });
          const deadline = Date.now() + args.waitSeconds * 1000;
          do {
            await new Promise((r) => setTimeout(r, timing.publishPollMs));
            after = await pointrRequest(g, `${base}/publish-contents-status`);
            const s = statusOf(after)?.toLowerCase();
            if (s === "completed" || s === "failed") break;
          } while (Date.now() < deadline);
        }
        const status = statusOf(after ?? before);
        const handle = await context.writeResource(
          "publishStatus",
          args.siteId.slice(0, 8),
          {
            siteId: args.siteId,
            dryRun: args.dryRun,
            before,
            after,
            status,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info("{mode}: site {sid} publish status {status}", {
          mode: args.dryRun ? "DRY RUN" : "Published",
          sid: args.siteId,
          status,
        });
        if (!args.dryRun && status?.toLowerCase() === "failed") {
          throw new Error(`Publish of site ${args.siteId} failed`);
        }
        return { dataHandles: [handle] };
      },
    },

    listWebhooks: {
      description:
        "Read content webhook configurations (header values removed) and recent delivery attempts.",
      arguments: ListWebhooksArgs,
      execute: async (
        args: z.infer<typeof ListWebhooksArgs>,
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        context.logger.info(
          "Reading webhook configurations and deliveries",
          {},
        );
        const base = `content/webhooks/clients/${
          encodeURIComponent(g.clientIdentifier)
        }`;
        const cfg = await pointrRequest(g, `${base}/webhook-configurations`);
        const configurations = listOf(
          cfg,
          ["webhookConfigurations", "configurations", "items"],
          "webhook-configurations",
        ).map(redactSecrets);
        const log = await pointrRequest(g, `${base}/webhooks`, {
          query: { pageNumber: 1, pageSize: args.pageSize },
        }) as Record<string, unknown> | null;
        // An empty page may omit the array; anything else unexpected fails.
        const deliveries = log && typeof log === "object" &&
            !Array.isArray(log) && log.webhooks === undefined &&
            log.totalCount === 0
          ? []
          : listOf(log, ["webhooks", "items"], "webhooks").map(redactSecrets);
        const handle = await context.writeResource("webhooks", "content", {
          configurations,
          deliveries,
          totalDeliveries: typeof log?.totalCount === "number"
            ? log.totalCount
            : null,
          capturedAt: new Date().toISOString(),
        });
        context.logger.info(
          "{c} webhook configurations, {d} recent deliveries",
          {
            c: configurations.length,
            d: deliveries.length,
          },
        );
        return { dataHandles: [handle] };
      },
    },

    matchResources: {
      description:
        "Pair resources from any system ({id, name?, email?}) with Pointr POIs by override, existing eid, name or mailbox. Writes the fid → resource id links and proposed eid assignments for setExternalIds. Pure computation, no API calls.",
      arguments: MatchResourcesArgs,
      execute: async (
        args: z.infer<typeof MatchResourcesArgs>,
        context: MethodContext,
      ) => {
        context.logger.info("Matching {r} resources against {p} POIs", {
          r: args.resources.length,
          p: args.pois.length,
        });
        const pois = args.pois.map((p) => PoiSummarySchema.parse(p));
        const result = matchResources(pois, args.resources, args.overrides);
        const handle = await context.writeResource(
          "resourceLinks",
          slugify(args.label),
          {
            label: args.label,
            matched: result.matches.length,
            ...result,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info(
          "Matched {m} of {r} resources; {u} unmatched, {a} ambiguous, {p} eid assignments proposed",
          {
            m: result.matches.length,
            r: result.matches.length + result.unmatched.length +
              result.ambiguous.length,
            u: result.unmatched.length,
            a: result.ambiguous.length,
            p: result.proposedExternalIds.length,
          },
        );
        return { dataHandles: [handle] };
      },
    },
  },
};
