# @dougschaefer/pointr

A [Swamp](https://swamp.club) extension for the Pointr Cloud v10 content API,
the service behind Pointr's 3D indoor maps and wayfinding. It reads the site,
building and level hierarchy, indexes POIs with their external ids and
centroids, reads features, published version stamps and webhook activity, and
pairs POIs with rooms, desks or other resources from a booking or directory
system so a map can act on what someone taps.

Writes are deliberately narrow and dry-run by default. Feature upserts use
`PUT .../features` (add or update) and never the `POST` endpoints, which in
Pointr's API delete every feature of that class in scope before inserting.
External-id assignment and site publishing also plan first and only write with
`dryRun: false`.

## Authentication

Pointr Cloud is a per-customer instance. The API lives at
`{baseUrl}/api/v10/...`, and tokens come from the per-client identity service:

```
POST {baseUrl}/api/v10/identity/clients/{clientIdentifier}/auth/token
```

Two grants are supported, chosen by which global arguments are set:

| Grant                | Global arguments          | What it can do                                                                       |
| -------------------- | ------------------------- | ------------------------------------------------------------------------------------ |
| `password`           | `username` + `password`   | Whatever the Pointr Cloud user's role allows; Editor or Admin to write and publish   |
| `client_credentials` | `licenseKey`              | The Web SDK's credential (role `Sdk`); expected to read published content only       |

When both are present the password grant wins. Run `checkAuth` to see the
grant, roles, permission count and expiry a credential actually gets. The token
itself is never stored, logged or echoed into an error.

```bash
swamp vault put pointr base-url
swamp vault put pointr client-identifier
swamp vault put pointr service-username
swamp vault put pointr service-password
swamp model create @dougschaefer/pointr-content my-pointr \
  --global-arg 'baseUrl=${{ vault.get(pointr, base-url) }}' \
  --global-arg 'clientIdentifier=${{ vault.get(pointr, client-identifier) }}' \
  --global-arg 'username=${{ vault.get(pointr, service-username) }}' \
  --global-arg 'password=${{ vault.get(pointr, service-password) }}'
```

### Global arguments

Every instance takes the same set of global arguments. Only `baseUrl` and
`clientIdentifier` are required, and which of the credential arguments you
fill in decides the grant described above, so a read-only instance can carry
just `licenseKey` while a writing instance needs `username` and `password`.

| Argument           | Default    | Notes                                                    |
| ------------------ | ---------- | -------------------------------------------------------- |
| `baseUrl`          | (required) | Instance API URL, e.g. `https://<tenant>-api.pointr.cloud`; https only |
| `clientIdentifier` | (required) | Pointr client GUID                                       |
| `licenseKey`       | none       | Client secret for the client-credentials grant; sensitive |
| `username`         | none       | Pointr Cloud user for the password grant                 |
| `password`         | none       | Password for `username`; sensitive                       |
| `apiVersion`       | `v10`      | `v9` is accepted for older instances                     |
| `timeoutMs`        | `30000`    | Per-request timeout                                      |
| `maxRetries`       | `3`        | Retries for 429 (any verb) and 5xx (GET and PUT only)    |

## Model: `@dougschaefer/pointr-content`

The extension ships one model type, and its methods split into reads that index
the map hierarchy and its POIs, the three write methods that plan first and
only touch Pointr with `dryRun: false`, and `matchResources`, which makes no
API calls at all. The table lists each method with the resource it writes.

| Method            | Writes              | What it does                                                                                     |
| ----------------- | ------------------- | ------------------------------------------------------------------------------------------------ |
| `checkAuth`       | `authCheck`         | Exchange credentials and record grant, roles, permissions and expiry                            |
| `listSites`       | `site`, `siteIndex` | Sites with their buildings and levels (published by default)                                    |
| `listPois`        | `poiIndex`, `poi`   | POIs in a site, building or level scope; compact index always, full features with `writeEach`  |
| `getFeature`      | `feature`           | One draft feature by fid                                                                         |
| `getVersions`     | `versions`          | Published content version stamps for change detection                                           |
| `upsertFeatures`  | `changeSet`         | Add or update draft features with PUT; dry run reports creates vs updates                       |
| `setExternalIds`  | `changeSet`         | Set or clear `eid` on draft features; refuses duplicate eids; dry run reports before and after  |
| `publishSite`     | `publishStatus`     | Publish a site and poll its status; dry run reads status only                                    |
| `listWebhooks`    | `webhooks`          | Webhook configurations and recent deliveries, credentials redacted                              |
| `matchResources`  | `resourceLinks`     | Pair resources from any system with POIs; links and proposed eids (no API calls)                |

Published POI reads are site-scoped only, while draft reads also accept
building and level scope.

## Write safeguards

Before `upsertFeatures`, `setExternalIds` or `publishSite` runs, a pre-flight
check labelled `policy` (`writeCredentials`) confirms that `baseUrl` is https,
`clientIdentifier` is set, and `username` and `password` are configured. Draft
edits and publishing need the password grant of an Editor or Admin user, so I
fail fast here rather than after the reads, with a 403. The check applies to dry
runs too, because the draft and publisher reads a dry run makes need the same
credential.

`setExternalIds` PUTs one feature at a time. When an item fails, I record it
as `failed` with its error, keep going with the rest, write the `external-ids`
changeSet with every item's status (`planned`, `unchanged`, `applied` or
`failed`) and a `failed` count, and only then throw. A partial failure always
leaves a record of exactly which external ids changed in Pointr.

## Webhook redaction

`listWebhooks` redacts recursively in both configurations and deliveries before
anything is stored. A redacted value reads `[redacted]`. Exactly what I cover:

- **Credential keys.** The value under any key containing secret, token,
  password, passwd, pwd, passphrase, passcode, authorization, api key, a
  signing/hmac/shared/private/encryption/subscription key (including
  `Ocp-Apim-Subscription-Key`), a service account key, a header value,
  signature, credential or cookie, and a scalar under a key that is exactly
  `auth` or `pin` (an `auth` object is walked by these same rules instead).
  Keys that only describe a credential and end in the whole word `Count` or
  `Algorithm` (`tokenCount`, `token_count`, `signatureAlgorithm`) are kept;
  `secretAccount` is not such a key and is redacted.
- **Header collections.** Under any key ending in `header` or `headers`
  (`headers`, `requestHeaders`, `customHeaders`, `httpHeaders`,
  `additionalHeaders`, `rawHeaders` and so on), every string and number is
  redacted and booleans are kept. A header map keeps its header names (the
  object keys) and loses every value, even for a header called `Key`, `Name`
  or `Header`. Only an object in pair form, one that also has a `value`, keeps
  its `name`, `key`, `header` or `headerName` field. A raw header string is
  replaced whole.
- **Name/value pairs elsewhere.** The `value` of a `{name, value}` or
  `{key, value}` pair, in any letter case, whose name starts with `x-`;
  mentions auth, api key, secret, token, shared, signature, password, passwd,
  passphrase, passcode, pwd, cookie, session or credential; is or ends in the
  separate word key, sig, pass or pin; or is camelCase ending in `Key`.
- **Strings.** A string longer than 256 KB is replaced whole with a marker
  instead of being scanned. A string holding JSON (a `requestBody` or
  `responseBody`) is parsed, redacted by these same rules and re-serialised;
  JSON nested too deeply to parse or walk safely is replaced whole with a
  marker. In other text I remove URL user-info (with or without a scheme, but
  keeping `mailto:`, `sip:`, `sips:`, `tel:` and `xmpp:` addresses); redact
  secret parameters (`sig`, `signature`, `token`, `access_token`,
  `refresh_token`, `id_token`, `code`, `key`, `apikey`, `secret`,
  `client_secret`, `password`, SAS parameters and the AWS signature,
  credential and security-token parameters) after `?`, `&`, `#` or `;`, or at
  the start of a form body; redact the value of a secret-named field in JSON
  text that did not parse (descriptive `Count`/`Algorithm` keys excepted);
  redact the secret path of Slack
  (`hooks.slack.com/services|workflows|triggers/...`), Teams/Office
  (`*.webhook.office.com/webhookb2/...`, `outlook.office.com/webhook/...`),
  Zapier (`hooks.zapier.com/hooks/catch/...`) and Discord webhook URLs, also
  with JSON-escaped slashes, while keeping the host; and redact auth-scheme
  credentials. After `Bearer`, `Basic` or `Token` (any case) the next word is
  always redacted when the scheme follows an `Authorization:` or
  `Proxy-Authorization:` header name. Elsewhere it is kept only when it is one
  of these prose words: token, tokens, auth, authentication, realm, scheme,
  header, credentials, setup, refresh, rejected, expired, missing, invalid,
  required ("Bearer token rejected"); any other word is redacted. After
  `Digest` with parameters, every parameter value except `realm`, `algorithm`
  and `qop` is redacted (`username`, `nonce`, `cnonce`, `response`, `opaque`,
  `uri`, `nc` and any other); a `Digest` with no parameters follows the same
  word rule as the other schemes.

Every rule is linear in the length of the string, so a long token or body
cannot stall `listWebhooks`.

## Retries and responses

A `429` is retried for every verb and a `5xx` for `GET` and `PUT` only (a
feature PUT is an add-or-update and safe to repeat; a publish `POST` is never
sent twice), up to `maxRetries`, honouring `Retry-After` capped at 60 seconds.
A `401` re-authenticates once with a fresh token. A response whose envelope I
do not recognise (neither a feature array nor a FeatureCollection, bare or
inside `result`) fails the method instead of being stored as "no features".
Network failures report the error's name and message, such as a DNS or TLS
error.

## Pairing POIs with resources

Rooms usually live in another system as well: a calendar, a room booking or
workplace platform, a CMMS, a spreadsheet. `matchResources` pairs those
records with POIs. It takes a plain list of `{id, name?, email?}`, so any
source works once a CEL `map()` puts its records into that shape.

It pairs in this order: an explicit override, a POI whose `eid` already equals
the resource id, an exact match on the normalized name (lowercased, punctuation
and words like "room" and "conference" removed), and then the mailbox's local
part. A POI pairs with at most one resource. Names that match more than one POI
are reported as ambiguous rather than guessed, and when the same id appears
more than once the last record wins.

The `resourceLinks` resource gives you the pairing two ways, so you can choose
whether it lives on the POI inside Pointr or in your own application's
configuration:

- **On the POI.** `proposedExternalIds` feeds `setExternalIds`, which stores
  each resource id as the POI's external id; `publishSite` then makes it
  visible to Pointr clients; the Web SDK looks a POI up by it with
  `getPoiByExternalId`. This needs a Pointr Cloud user with Editor rights.
- **In your application.** `links` (and `linksJson`, the same map as a string)
  maps each POI `fid` to its resource id for an app or signage card that keeps
  its own configuration. Nothing is written to Pointr, so a read-only
  credential is enough.

```yaml
# workflow step: pair a site's published POIs with rooms from another model
- name: match
  task:
    type: model_method
    modelIdOrName: my-pointr
    methodName: matchResources
    inputs:
      label: hq
      pois: ${{ data.findBySpec("my-pointr", "poiIndex").filter(d, d.attributes.stage == "published")[0].attributes.pois }}
      resources: ${{ data.findBySpec("my-rooms", "room").map(r, {"id": r.attributes.id, "name": r.attributes.displayName}) }}
```

## Notes

A few behaviours of the Pointr Cloud API itself shape how the model reads and
how its errors should be interpreted, and they are worth knowing before you
point it at a large site.

- Pointr Cloud returns whole FeatureCollections with no paging; prefer building
  or level scope on large sites.
- Error bodies come as `{message}` or `{error:{code,message}}`; both are read.
- A 403 on a draft write or publish usually means the credential is a
  license-key (`Sdk`) token or a User-role account.
- POI centroids are always `[x, y]`; a 3-D position loses its z value, and a
  malformed geometry yields a null centroid.

## Upgrading to 2026.12.14.2

No action needed. This release widens the webhook redaction described above;
`tokenCount` and `signatureAlgorithm` style fields, which 2026.12.14.1 redacted,
are now kept, and strings over 256 KB in webhook data are stored as a marker.

## Upgrading to 2026.12.14.1

Existing instances need no change: `maxRetries` defaults to 3. A workflow that
runs a write method with only a `licenseKey` now stops at the `policy` check;
add `username` and `password` for an editor account. `setExternalIds` now
throws after writing its changeSet when any item fails, and `changeSet` records
carry a `failed` count. A response with an unexpected shape now fails instead
of producing an empty record.
