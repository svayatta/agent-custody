import { z } from "zod";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { isAddressRange } from "./addresses.ts";
import { DEFAULT_APPROVAL_LIFETIME_SECONDS } from "./approval.ts";
import { agentOrigin, normalizeAuthority } from "./web-bot-auth.ts";
import { ARGS_FINDINGS, RESULT_FINDINGS } from "./receipt.ts";
import { ACCESS_TOKEN_ALGORITHMS, authorizationServerUrlProblem } from "./access-token.ts";

function distance(a: string, b: string): number {
  const row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = row[0]!;
    row[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const keep = row[j]!;
      row[j] = Math.min(row[j]! + 1, row[j - 1]! + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = keep;
    }
  }
  return row[b.length]!;
}

/** The known key nearest to an unknown one, within two edits and ignoring case. */
function nearestKey(key: string, known: readonly string[]): string | undefined {
  let best: string | undefined;
  let edits = 3;
  for (const k of known) {
    const d = distance(k.toLowerCase(), key.toLowerCase());
    if (d < edits) [best, edits] = [k, d];
  }
  return best;
}

/**
 * Every object in a config refuses a key it does not know. A plain object drops the key, and the setting it was meant
 * for keeps its default: a log configured with "hashonly" would receive whole receipts. The message names the known key
 * nearest to the unknown one.
 */
function strict<T extends z.ZodRawShape>(shape: T) {
  const known = Object.keys(shape);
  return z.strictObject(shape, {
    error: (iss) => {
      if (iss.code !== "unrecognized_keys") return undefined;
      const keys = iss.keys.map((key) => {
        const near = nearestKey(key, known);
        return `"${key}"${near ? ` (did you mean "${near}"?)` : ""}`;
      });
      return `unknown key${keys.length > 1 ? "s" : ""} ${keys.join(", ")}`;
    },
  });
}

/**
 * The problems of a config that does not parse, one line each, after the path of the key. For a union, such as the kinds
 * of upstream, the lines are those of the alternative the value fits best: the one with no complaint about the value
 * itself, then the fewest problems, then the deepest.
 */
export function configIssues(issues: readonly z.core.$ZodIssue[], at: readonly PropertyKey[] = []): string[] {
  return issues.flatMap((issue) => {
    const path = [...at, ...issue.path];
    if (issue.code === "invalid_union") {
      const fits = issue.errors.filter((alt) => alt.every((i) => i.path.length > 0 || i.code === "unrecognized_keys"));
      const depth = (alt: z.core.$ZodIssue[]) => Math.max(...alt.map((i) => i.path.length));
      const best = fits.reduce<z.core.$ZodIssue[] | undefined>((a, b) => (!a || b.length < a.length || (b.length === a.length && depth(b) > depth(a)) ? b : a), undefined);
      if (best) return configIssues(best, path);
    }
    return [`${path.length ? `${path.map(String).join(".")}: ` : ""}${issue.message}`];
  });
}

/** Reads a config file. A config with any problem, an unknown key included, is refused before anything starts. */
function readConfig<S extends z.ZodType>(schema: S, path: string): z.output<S> {
  const parsed = schema.safeParse(JSON.parse(readFileSync(path, "utf8")));
  if (!parsed.success) throw new Error(`${path} is not a valid config: ${configIssues(parsed.error.issues).join("; ")}`);
  return parsed.data;
}

/** The versions of the config format that this release reads. A config without `version` is version 1. */
const CONFIG_VERSIONS = [1] as const;

/**
 * First in every config schema, so that a version this release does not read is named before any key it does not know.
 * A release that renames or removes a key adds the next version.
 */
const ConfigVersionSchema = z.literal(CONFIG_VERSIONS, { error: (iss) => `this release reads config version ${CONFIG_VERSIONS.join(" or ")}, not ${JSON.stringify(iss.input)}` }).optional();

/** Where receipts are logged: a local file, or a log reached over HTTP whose bearer token comes from an environment variable. */
const LogSchema = strict({ url: z.string().url(), tokenEnv: z.string().min(1).optional(), /** send leaf hashes only; the log never holds the receipt. Use it for any log run by someone else */ hashOnly: z.boolean().optional(), /** milliseconds one append may take before the log counts as unreachable; default 10000 */ timeoutMs: z.number().int().positive().optional(), /** the log's public key files; every append's answer is checked against them before a call is forwarded. Without them the log's key document is fetched from the log itself on first use and pinned, which catches a log that turns dishonest later but not one dishonest from the start; required with precommit. */ keys: z.array(z.string().min(1)).optional(), /** the id the log must write into every tree head; an answer for another log is refused */ logId: z.string().min(1).optional() });
export const ONE_LOG = "exactly one of logFile or log is required";
const oneLog = { message: ONE_LOG };
/** Optional OpenTelemetry export: every receipt also becomes a span at this OTLP/HTTP collector, after it is issued. Never on the evidence path. */
const OtelSchema = strict({ url: z.string().url(), headersEnv: z.record(z.string(), z.string().min(1)).optional(), serviceName: z.string().min(1).optional() });
const SplunkSchema = strict({ url: z.string().url(), tokenEnv: z.string().min(1), index: z.string().min(1).optional(), source: z.string().min(1).optional(), sourcetype: z.string().min(1).optional(), host: z.string().min(1).optional() });
const hasOneLog = (c: { logFile?: string | undefined; log?: unknown }) => (c.logFile ? 1 : 0) + (c.log ? 1 : 0) === 1;

/** What a receipt carries of one side of a call: everything, commitments only, or commitments with the value encrypted under the customer's key; `clear` names the top-level fields kept in clear either way. */
const CaptureSideSchema = strict({ mode: z.enum(["clear", "digest", "encrypted"]), clear: z.array(z.string().min(1)).optional() });
/** Per tool (or "*"): how the arguments, the result, and the facts are captured. Digests and signatures are always over the whole call. */
const CaptureSchema = z.record(z.string().min(1), strict({ args: CaptureSideSchema.optional(), result: CaptureSideSchema.optional(), facts: CaptureSideSchema.optional() }));

/** One REST endpoint offered to the agent as a tool. `{name}` segments in the path come from the call's arguments; the rest go to the query on GET and DELETE, or to a JSON body otherwise. */
const RestToolSchema = strict({
  name: z.string().min(1),
  description: z.string().optional(),
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]).default("GET"),
  path: z.string().min(1),
  /** argument names sent as query parameters, when the default placement is not wanted */
  query: z.array(z.string().min(1)).optional(),
  /** "none" sends no body even on POST; "form" sends application/x-www-form-urlencoded, nesting as `a[b]` and `a[0]`, which Stripe's v1 API expects */
  body: z.enum(["json", "form", "none"]).default("json"),
  /** The gateway supplies its durable operation key in this header; callers cannot choose or override it. */
  idempotencyHeader: z.string().regex(/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/).optional(),
  /** the JSON Schema the agent sees; default accepts any object */
  inputSchema: z.record(z.string(), z.unknown()).default({ type: "object" }),
});
export type RestToolConfig = z.infer<typeof RestToolSchema>;

/** RFC 8693 token exchange at the token endpoint of the `oauth` issuer: the caller's access token for one whose audience is the upstream, asked for by the gateway as an OAuth client */
const TokenExchangeSchema = strict({
  /** the upstream's identifier at the authorisation server: the exchanged token's audience */
  audience: z.string().min(1),
  /** the scope to ask for, space-separated; absent leaves it to the authorisation server */
  scope: z.string().min(1).optional(),
  /** the gateway's client id at the authorisation server */
  clientId: z.string().min(1),
  /** the environment variable holding the gateway's client secret, sent with HTTP Basic; a missing variable fails at startup */
  clientSecretEnv: z.string().min(1),
  /** one exchange's budget. Default 3000 */
  timeoutMs: z.number().int().positive().default(3_000),
});

/** where a client secret or a user's code goes: https, or http to a loopback address, with no user name or password */
const upstreamAuthUrl = z.string().refine((u) => authorizationServerUrlProblem(u) === null, { message: "an https URL, or http to a loopback address, with no user name or password" });
/** a user's own consent at an upstream's authorisation server (authorization code with PKCE), into the vault */
const VaultOAuthSchema = strict({
  authorizationEndpoint: upstreamAuthUrl,
  tokenEndpoint: upstreamAuthUrl,
  clientId: z.string().min(1),
  /** the environment variable holding the gateway's client secret at the upstream's authorisation server; a missing variable fails at startup */
  clientSecretEnv: z.string().min(1),
  /** HTTP Basic (RFC 6749, section 2.3.1), or client_id and client_secret in the form. Default basic */
  clientAuth: z.enum(["basic", "post"]).default("basic"),
  scope: z.string().min(1).optional(),
  /** RFC 8707 resource, sent with the authorization request, the redemption, and each refresh; for an MCP upstream it defaults to the upstream's url */
  resource: z.string().url().optional(),
  /** where the authorisation server sends the browser back: the gateway over HTTP serves its path, and it is registered there. Each upstream has its own */
  redirectUri: upstreamAuthUrl.refine((u) => !URL.canParse(u) || (!new URL(u).search && !new URL(u).hash), { message: "the redirect URI has no query or fragment" }),
  /** one request to the token endpoint; at most 60 s, so that a refresh never holds an entry's lock for long. Default 3000 */
  timeoutMs: z.number().int().positive().max(60_000).default(3_000),
});
/** a credential kept for each user in the gateway's vault; without `oauth`, only an operator puts entries in */
const VaultCredentialSchema = strict({ oauth: VaultOAuthSchema.optional() });
/** the caller's own credential in place of the gateway's: the caller's access token exchanged, or one kept for the caller in the vault. Only a session opened with an access token has one; any other call is not sent */
const CredentialSchema = strict({ exchange: TokenExchangeSchema.optional(), vault: VaultCredentialSchema.optional() })
  .refine((c) => !!c.exchange !== !!c.vault, { message: "credential takes exactly one of exchange or vault" });
/** a tool of an MCP server that takes the caller's credential, declared here because the gateway cannot list it at startup, when there is no caller */
const McpToolSchema = strict({
  name: z.string().min(1),
  description: z.string().optional(),
  /** the JSON Schema the agent sees; default accepts any object */
  inputSchema: z.record(z.string(), z.unknown()).default({ type: "object" }),
});
/** true when `headers` or `headerEnv` names Authorization, in any case */
const setsAuthorization = (u: { headers?: Record<string, string> | undefined; headerEnv?: Record<string, string> | undefined }) => [...Object.keys(u.headers ?? {}), ...Object.keys(u.headerEnv ?? {})].some((h) => h.toLowerCase() === "authorization");

/** A plain HTTP API as an upstream: no MCP server needed. Secrets come from the environment through headerEnv, never from the file or the agent. */
const RestUpstreamSchema = strict({
  baseUrl: z.string().url(),
  headers: z.record(z.string(), z.string()).optional(),
  /** header name to environment variable, e.g. { "authorization": "STRIPE_BEARER" }; a missing variable fails at startup */
  headerEnv: z.record(z.string(), z.string().min(1)).optional(),
  /** a credential for each caller in place of the gateway's own: the caller's access token exchanged for one whose audience is this API, or one kept for the caller in the vault, in Authorization. Only a session opened with an access token has one; any other call is not sent */
  credential: CredentialSchema.optional(),
  timeoutMs: z.number().int().positive().default(30_000),
  tools: z.array(RestToolSchema).min(1),
}).refine((r) => !r.credential?.exchange || !setsAuthorization(r), { message: "with credential, the exchanged token goes in Authorization: headers and headerEnv cannot set it" })
  .refine((r) => !r.credential?.vault || !setsAuthorization(r), { message: "with credential, the caller's token from the vault goes in Authorization: headers and headerEnv cannot set it" });
export type RestUpstreamConfig = z.infer<typeof RestUpstreamSchema>;

/** Another agent, reached over the A2A protocol, as an upstream. Its agent card is fetched at startup; the gateway offers `<prefix>.send`, which delegates a task to it, `<prefix>.card`, a read of the card for use as a fact, and one tool for each other A2A method. */
const A2aUpstreamSchema = strict({
  /** the agent's base URL (its card is at /.well-known/agent-card.json) or the card's URL itself */
  url: z.string().url(),
  headers: z.record(z.string(), z.string()).optional(),
  /** header name to environment variable, as for a REST upstream */
  headerEnv: z.record(z.string(), z.string().min(1)).optional(),
  /** how long one delegated task may take, streamed or not; default two minutes */
  timeoutMs: z.number().int().positive().default(120_000),
  /** the tool names are `<prefix>.send`, `<prefix>.card` and so on; default "a2a". Give each A2A upstream its own prefix. */
  prefix: z.string().min(1).regex(/^[A-Za-z0-9_-]+$/).default("a2a"),
  /** other origins the agent's card may name as its endpoint, e.g. ["https://rpc.example.com"]. By default the endpoint must be on the origin of `url`, because the headers above are sent to it. */
  endpointOrigins: z.array(z.string().url()).optional(),
  /** the caller's own credential in place of the gateway's, sent with each task and each read of the card through `<prefix>.card`; the card read at startup is read without it */
  credential: CredentialSchema.optional(),
}).refine((a) => !a.credential?.exchange || !setsAuthorization(a), { message: "with credential, the exchanged token goes in Authorization: headers and headerEnv cannot set it" })
  .refine((a) => !a.credential?.vault || !setsAuthorization(a), { message: "with credential, the caller's token from the vault goes in Authorization: headers and headerEnv cannot set it" });
export type A2aUpstreamConfig = z.infer<typeof A2aUpstreamSchema>;

type McpCredentialShape = { credential?: unknown; tools?: unknown; tokenEnv?: unknown };

/** The kinds of upstream, each with the `extra` keys; a strict object cannot be intersected with another, so `name` goes in here. */
const upstreamSchema = <T extends z.ZodRawShape>(extra: T) => z.union([
  strict({ command: z.string(), args: z.array(z.string()).default([]), env: z.record(z.string(), z.string()).optional(), ...extra }),
  strict({
    url: z.string().url(),
    tokenEnv: z.string().min(1).optional(),
    /** the caller's own credential in place of the gateway's, on every request of a session's own MCP session */
    credential: CredentialSchema.optional(),
    /** the tools of a server that takes the caller's credential, which the gateway cannot list at startup */
    tools: z.array(McpToolSchema).min(1).optional(),
    ...extra,
  })
    .refine((u: McpCredentialShape) => !u.credential || !!u.tools, { path: ["tools"], message: "an MCP server that takes the caller's credential is not asked for its tools at startup, when there is no caller: declare them in tools" })
    .refine((u: McpCredentialShape) => !u.credential || !u.tokenEnv, { path: ["tokenEnv"], message: "with credential, the caller's token goes in Authorization: tokenEnv cannot set it" })
    .refine((u: McpCredentialShape) => !!u.credential || !u.tools, { path: ["tools"], message: "tools are declared only beside credential: the gateway asks any other MCP server for its own" }),
  strict({ rest: RestUpstreamSchema, ...extra }),
  strict({ a2a: A2aUpstreamSchema, ...extra }),
]);
const UpstreamSchema = upstreamSchema({});
export type UpstreamConfig = z.infer<typeof UpstreamSchema>;

const upstreamsOf = (c: { upstream?: UpstreamConfig | undefined; upstreams?: UpstreamConfig[] | undefined }): UpstreamConfig[] => [...(c.upstream ? [c.upstream] : []), ...(c.upstreams ?? [])];
const credentialOf = (u: UpstreamConfig) => ("rest" in u ? u.rest.credential : "a2a" in u ? u.a2a.credential : "url" in u ? u.credential : undefined);

const FactSchema = strict({
  /** key under context.facts */
  name: z.string().min(1),
  /** upstream tool the gateway calls to obtain the fact */
  tool: z.string().min(1),
  /** argument template; values of the form "$args.<key>" are taken from the intercepted call. A name is not empty: a capture note cannot name an empty path segment */
  args: z.record(z.string().min(1), z.string()),
  /** which intercepted tools trigger this lookup */
  forTools: z.array(z.string().min(1)).min(1),
  /** when true and a "$args.<key>" the template needs is absent from the call, the lookup is skipped and the fact is simply not present */
  optional: z.boolean().default(false),
});

type CaptureRuleConfig = z.infer<typeof CaptureSchema>[string];
const ownRule = (capture: Record<string, CaptureRuleConfig> | undefined, tool: string) => (capture && Object.hasOwn(capture, tool) ? capture[tool] : undefined);
const privateRule = (rule: CaptureRuleConfig | undefined) => !!rule && [rule.args, rule.result, rule.facts].some((side) => !!side && side.mode !== "clear");

const channelVia = (c: { slack?: unknown; jira?: unknown }): "slack" | "jira" | "servicenow" => (c.slack ? "slack" : c.jira ? "jira" : "servicenow");

/** The client secret goes to these URLs: https, or http to this host only (a local IdP, a test). */
const idpUrl = z.string().url().refine((u) => {
  const url = new URL(u);
  return url.protocol === "https:" || (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname));
}, { message: "an IdP URL is https, or http to localhost" });
/** A URL the gateway sends a secret to or links to: https, or http to this host only; no user name, password, query, or fragment. */
const serviceUrl = z.string().url().refine((u) => {
  const url = new URL(u);
  return (url.protocol === "https:" || (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))) && !url.username && !url.password && !url.search && !url.hash;
}, { message: "a URL here is https, or http to localhost, with no user name, password, query, or fragment" });
const channelTimeout = z.number().int().positive().max(30_000).optional();
/** The vendors that approvers are asked in, and how the gateway reaches each. */
const ApprovalChannelsSchema = strict({
  /** the console as approvers reach it; each message links to its request there */
  consoleUrl: serviceUrl,
  /** how long an answer counts after the message; default: maxLifetimeSeconds, else 3600 */
  expiresSeconds: z.number().int().positive().optional(),
  slack: strict({
    tokenEnv: z.string().min(1),
    /** needed by a rule in answer mode: the receiver and the gateway check each press with it */
    signingSecretEnv: z.string().min(1).optional(),
    teamId: z.string().regex(/^T[A-Z0-9]{2,20}$/).optional(),
    /** default https://slack.com/api */
    apiUrl: serviceUrl.optional(),
    /** default 5000 */
    timeoutMs: channelTimeout,
  }).optional(),
  jira: strict({
    url: serviceUrl,
    /** set: Basic user:token (Jira Cloud); unset: Bearer token, for link mode on Data Center only */
    user: z.string().min(1).optional(),
    tokenEnv: z.string().min(1),
    timeoutMs: channelTimeout,
  }).optional(),
  servicenow: strict({
    url: serviceUrl,
    user: z.string().min(1),
    passwordEnv: z.string().min(1),
    /** the table of the record the gateway creates; it must extend task */
    table: z.string().regex(/^[a-z][a-z0-9_]{0,79}$/),
    timeoutMs: channelTimeout,
  }).optional(),
});
/** Where a tool rule asks its approvers, and whether the answer is given there (`answer`) or only the link is (`link`). */
const ChannelRuleSchema = strict({
  slack: strict({ to: z.string().regex(/^[CG][A-Z0-9]{2,20}$/), approvers: z.array(z.string().regex(/^[UW][A-Z0-9]{2,20}$/)).max(20).optional() }).optional(),
  jira: strict({ serviceDeskId: z.string().regex(/^\d{1,18}$/), requestTypeId: z.string().regex(/^\d{1,18}$/), approvers: z.array(z.string().regex(/^[A-Za-z0-9:_-]{1,128}$/)).max(20).optional(), approversField: z.string().regex(/^customfield_\d{1,10}$/).optional() }).optional(),
  servicenow: strict({ approvers: z.array(z.string().regex(/^[0-9a-f]{32}$/)).max(20).optional() }).optional(),
  mode: z.enum(["link", "answer"]).default("link"),
}).refine((c) => [c.slack, c.jira, c.servicenow].filter((x) => x !== undefined).length === 1, { message: "a channel names exactly one of slack, jira, or servicenow" })
  .refine((c) => { const ids = (c.slack ?? c.jira ?? c.servicenow)?.approvers ?? []; return new Set(ids).size === ids.length; }, { message: "each approver is listed once" });

/** The enterprise IdP that approvers answer through, by OpenID CIBA in poll mode. */
const ApprovalIdpSchema = strict({
  /** the IdP's issuer, as its ID tokens name it */
  issuer: z.string().min(1),
  /** the endpoints, from the IdP's discovery document */
  backchannelEndpoint: idpUrl,
  tokenEndpoint: idpUrl,
  jwksUri: idpUrl,
  clientId: z.string().min(1),
  /** the environment variable holding the client secret; the gateway authenticates with client_secret_basic */
  clientSecretEnv: z.string().min(1),
  /** where the request carries the action digest: RFC 9396 authorization_details, where the IdP supports them, or binding_message */
  binding: z.enum(["authorization_details", "binding_message"]),
  /** the authorization_details type that the IdP knows; default "agent_custody_action" */
  authorizationDetailsType: z.string().min(1).optional(),
  /** how long a call is held for the approver's answer; default 50 */
  holdSeconds: z.number().int().positive().max(600).optional(),
  /** how many calls may be held for the IdP's answer at once; a call past it is refused without asking; default 5 */
  maxPending: z.number().int().positive().max(100).optional(),
});

/** Signed human approvals are independent of Cedar: an approving artifact binds the whole call and is used once. */
const ApprovalsSchema = strict({
  /** the approvers' public keys; needed when a tool rule takes signed approvals */
  trustedKeys: z.array(z.string().min(1)).default([]),
  usedDir: z.string().min(1),
  /** The longest lifetime (expiresAt minus issuedAt) that the gateway accepts. The signer chooses the expiry, and this caps it. Default: 3600. */
  maxLifetimeSeconds: z.number().int().positive().optional(),
  /**
   * Human in the loop: a protected call that arrives without an approval also leaves a request in `dir`, which an approver
   * signs with `agent-custody approvals approve`; the same call sent again then takes the signed envelope from it.
   */
  requests: strict({ dir: z.string().min(1) }).optional(),
  /** The IdP that the tool rules with `idp` ask through. */
  idp: ApprovalIdpSchema.optional(),
  /** The vendors that the tool rules with `channel` ask in. */
  channels: ApprovalChannelsSchema.optional(),
  tools: z.array(strict({
    tool: z.string().min(1),
    minApprovers: z.union([z.literal(1), z.literal(2)]).default(1),
    /** Argument names carrying these values; omitted names default to amount, currency, and beneficiary. */
    fields: strict({ amount: z.string().min(1).optional(), currency: z.string().min(1).optional(), beneficiary: z.string().min(1).optional() }).optional(),
    /**
     * Hold the call and ask this approver (the IdP's `login_hint`) through `approvals.idp`, in place of a signed approval.
     * With `subject`, only a token whose `sub` is this subject approves.
     */
    idp: strict({ approver: z.string().min(1), subject: z.string().min(1).optional() }).optional(),
    /** Ask the approvers in Slack, Jira, or ServiceNow, through `approvals.channels`. */
    channel: ChannelRuleSchema.optional(),
  })).min(1).refine((tools) => new Set(tools.map((t) => t.tool)).size === tools.length, { message: "approval tool names must be unique" }),
}).refine((a) => a.tools.every((t) => t.idp || t.channel?.mode === "answer") || a.trustedKeys.length > 0, { message: "trustedKeys needs a key for a tool rule that takes signed approvals", path: ["trustedKeys"] })
  .refine((a) => !a.tools.some((t) => t.idp) || !!a.idp, { message: "a tool rule with idp needs approvals.idp", path: ["idp"] })
  .refine((a) => a.tools.every((t) => !(t.idp && t.channel)), { message: "a tool rule asks through the IdP or in a channel, not both", path: ["tools"] })
  .refine((a) => !a.tools.some((t) => t.channel) || !!a.requests, { message: "a tool rule with channel needs approvals.requests", path: ["requests"] })
  .refine((a) => a.tools.every((t) => !t.channel || !!a.channels?.[channelVia(t.channel)]), { message: "a tool rule with channel needs the settings of its vendor in approvals.channels", path: ["channels"] })
  .refine((a) => a.tools.every((t) => t.channel?.mode !== "answer" || (t.channel[channelVia(t.channel)]?.approvers?.length ?? 0) >= t.minApprovers), { message: "a channel rule in answer mode lists at least minApprovers approvers", path: ["tools"] })
  .refine((a) => a.tools.every((t) => !t.channel?.jira || t.channel.mode !== "answer" || !!a.channels?.jira?.user), { message: "a Jira rule in answer mode needs channels.jira.user, the Jira Cloud account's email; answer mode does not work with Data Center, so use link mode there", path: ["channels"] })
  .refine((a) => a.tools.every((t) => !t.channel?.slack || t.channel.mode !== "answer" || (!!a.channels?.slack?.signingSecretEnv && !!a.channels.slack.teamId)), { message: "a Slack rule in answer mode needs channels.slack.signingSecretEnv and teamId", path: ["channels"] })
  .refine((a) => a.channels?.expiresSeconds === undefined || a.channels.expiresSeconds <= (a.maxLifetimeSeconds ?? DEFAULT_APPROVAL_LIFETIME_SECONDS), { message: "channels.expiresSeconds is at most maxLifetimeSeconds (default 3600)", path: ["channels", "expiresSeconds"] })
  .refine((a) => a.tools.every((t) => !t.idp || t.minApprovers === 1), { message: "an approval through the IdP has one approver: minApprovers is 1", path: ["tools"] });
/** Amounts and limits are integer minor units; one budget is shared by every principal and agent on this database. */
const OperationBudgetSchema = strict({ id: z.string().min(1).max(128), currency: z.string().regex(/^[A-Z]{3}$/), limit: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER) });
const OperationReconcileSchema = strict({
  tool: z.string().min(1),
  /** Only the gateway-derived idempotency key may be substituted. The agent's operation id never reaches a receipt, and reconciliation never takes new caller arguments. */
  args: z.record(z.string(), z.string()).refine((args) => Object.values(args).every((v) => !v.startsWith("$") || v === "$operation.idempotencyKey"), { message: "reconciliation templates only support $operation.idempotencyKey" }),
  statusPath: z.string().min(1).max(512).refine((path) => path.split(".").every((part) => part.length > 0), { message: "reconciliation statusPath must have nonempty dot-separated parts" }),
  /** The provider record must echo this operation's idempotency key before it may close the reservation. */
  identityPath: z.string().min(1).max(512).refine((path) => path.split(".").every((part) => part.length > 0), { message: "reconciliation identityPath must have nonempty dot-separated parts" }).default("idempotencyKey"),
  confirmed: z.array(z.string().min(1).max(128)).min(1),
  failed: z.array(z.string().min(1).max(128)).min(1),
  pending: z.array(z.string().min(1)).default([]),
}).refine((r) => {
  const statuses = [...r.confirmed, ...r.failed, ...(r.pending ?? [])];
  return new Set(statuses).size === statuses.length;
}, { message: "reconciliation statuses must be distinct" });
const OperationToolSchema = strict({
  tool: z.string().min(1),
  budget: z.string().min(1),
  amountField: z.string().min(1).default("amount"),
  currencyField: z.string().min(1).default("currency"),
  idempotencyHeader: z.string().regex(/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/).default("Idempotency-Key"),
  reconcile: OperationReconcileSchema,
});
const OperationsSchema = strict({
  database: z.string().min(1),
  budgets: z.array(OperationBudgetSchema).min(1),
  tools: z.array(OperationToolSchema).min(1),
}).superRefine((operations, ctx) => {
  const budgets = new Set<string>();
  for (const [i, budget] of operations.budgets.entries()) {
    if (budgets.has(budget.id)) ctx.addIssue({ code: "custom", path: ["budgets", i, "id"], message: "duplicate operation budget" });
    budgets.add(budget.id);
  }
  const tools = new Set<string>();
  for (const [i, tool] of operations.tools.entries()) {
    if (tools.has(tool.tool)) ctx.addIssue({ code: "custom", path: ["tools", i, "tool"], message: "duplicate financial operation tool" });
    tools.add(tool.tool);
    if (!budgets.has(tool.budget)) ctx.addIssue({ code: "custom", path: ["tools", i, "budget"], message: "unknown operation budget" });
  }
  for (const [i, tool] of operations.tools.entries()) {
    if (tools.has(tool.reconcile.tool)) ctx.addIssue({ code: "custom", path: ["tools", i, "reconcile", "tool"], message: "a reconciliation read cannot be a financial operation tool" });
  }
});
export type OperationsConfig = z.infer<typeof OperationsSchema>;
export type OperationToolConfig = z.infer<typeof OperationToolSchema>;
/** The most calls in the last 10 seconds (`burst`), 60 seconds (`minute`), and 24 hours (`day`), the call itself included. */
const RateLimitSchema = strict({ burst: z.number().int().positive().optional(), minute: z.number().int().positive().optional(), day: z.number().int().positive().optional() })
  .refine((limit) => limit.burst !== undefined || limit.minute !== undefined || limit.day !== undefined, { message: "a rate limit names at least one of burst, minute, and day" });
export type RateLimitConfig = z.infer<typeof RateLimitSchema>;

/** The engine is sent the content of calls: https, or http to this host only, and no credential, query, or fragment in the URL, which `check` and the start line print. */
const contentEngineUrl = z.string().url().refine((u) => {
  const url = new URL(u);
  return !url.username && !url.password && !url.search && !url.hash && (url.protocol === "https:" || (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)));
}, { message: "a content engine URL is https, or http to localhost, with no credentials, query, or fragment in it" });
const ContentChecksSchema = strict({
  /** false: no detector runs, and receipts carry no findings. Default true */
  enabled: z.boolean().optional(),
  /** the most characters of one call's arguments, or of one result, that are read. Default 262144 */
  maxChars: z.number().int().min(1_024).max(16_777_216).optional(),
  /** an outside engine in place of the built-in rule set: only a verdict signed under keyFile counts */
  engine: strict({
    name: z.string().regex(/^[A-Za-z0-9._-]{1,64}$/),
    url: contentEngineUrl,
    keyFile: z.string().min(1),
    /** one question's budget, the answer's body included. Default 1500 */
    timeoutMs: z.number().int().positive().max(60_000).optional(),
    /** no verified verdict: "deny" (default) withholds the call or the result; "absent" lets the policy decide without the findings */
    onFailure: z.enum(["deny", "absent"]).optional(),
    /** questions waiting on the engine at once. Default 64 */
    maxInFlight: z.number().int().positive().max(10_000).optional(),
    /** the largest answer read. Default 65536 */
    maxResponseBytes: z.number().int().positive().max(1_048_576).optional(),
  }).optional(),
});

/** What strict mode refuses in a config, whether or not it is on: an empty list means the config can run strict. */
export function strictRefusals(c: { logFile?: string | undefined; log?: { hashOnly?: boolean | undefined; keys?: string[] | undefined } | undefined }): string[] {
  const out: string[] = [];
  if (c.logFile || !c.log) out.push("strict mode needs a remote log: logFile is a log the operator can rewrite; set log.url to a log someone else runs");
  else {
    if (!c.log.hashOnly) out.push("strict mode needs log.hashOnly: the log is run by someone else, so send it leaf hashes, not receipts");
    if (!c.log.keys?.length) out.push("strict mode needs log.keys: the log's public key files, pinned, to check its answer before any call is forwarded");
  }
  return out;
}

/**
 * a URL that can name a protected resource (RFC 9728, RFC 8707): https, or http to a loopback address, with no
 * credentials, query, or fragment, written as `new URL` writes it, so that the metadata names the resource exactly as its
 * address is made from it. A resource with no path may leave out the trailing slash.
 */
const resourceIdentifier = (u: string): boolean => {
  if (authorizationServerUrlProblem(u) !== null || /[?#]/.test(u)) return false;
  const { href, pathname } = new URL(u);
  return u === href || (pathname === "/" && `${u}/` === href);
};

/** An authorisation server whose JWT access tokens (RFC 9068) are accepted in place of a grant, at a gateway over HTTP or at a door. */
const OAuthSchema = strict({
  /** the authorisation server's issuer identifier, exactly as its tokens' `iss`: https, or http to a loopback address, with no query or fragment */
  issuer: z.string().refine((u) => authorizationServerUrlProblem(u) === null && !new URL(u).search && !new URL(u).hash, { message: "the issuer is an https URL, or http to a loopback address, with no credentials, query, or fragment" }),
  /** this gateway's or door's resource identifier: a token is accepted only when its `aud` names it */
  audience: z.string().min(1),
  /** the URL that the protected resource metadata names, and that its address and the 401 challenge are made from. Default `audience`, which must then be such a URL */
  resource: z.string().refine(resourceIdentifier, { message: "the resource is an https URL, or http to a loopback address, with no credentials, query, or fragment, in normal form: as new URL(resource).href writes it, or without the trailing slash when it has no path" }).optional(),
  /** the signature algorithms accepted. Default RS256, which RFC 9068 asks every authorisation server to support */
  algorithms: z.array(z.enum(ACCESS_TOKEN_ALGORITHMS)).min(1).default(["RS256"]),
  /** how far the authorisation server's clock may be from this one, for `exp`, `nbf`, and `iat`. Default 60, at most 300 */
  clockSkewSeconds: z.number().int().nonnegative().max(300).default(60),
  /** one metadata or key set fetch's budget. Default 3000 */
  timeoutMs: z.number().int().positive().default(3_000),
  /** how long the metadata and key set are kept; a failed fetch is retried after 30 s. Default 300, at most 3600 */
  cacheSeconds: z.number().int().positive().max(3_600).default(300),
  /** what a scope that names a tool (or, at the door, a route) starts with, such as "tools:"; other scopes name nothing. Default empty: every scope names one */
  scopePrefix: z.string().default(""),
}).refine((o) => o.resource !== undefined || resourceIdentifier(o.audience), { path: ["resource"], message: "the audience is not an https URL, or http to a loopback address, with no credentials, query, or fragment, in normal form, so it cannot name the resource in its metadata: set resource to this gateway's or door's URL" });
export type OAuthConfig = z.infer<typeof OAuthSchema>;

export const GatewayConfigSchema = strict({
  version: ConfigVersionSchema,
  identity: strict({ keyFile: z.string() }),
  /** the upstream: an MCP server to spawn over stdio, an MCP URL to reach over Streamable HTTP with an optional bearer token from the environment, or a REST API described as tools */
  upstream: UpstreamSchema.optional(),
  /** several upstreams behind one gateway and one grant; each tool name must belong to exactly one of them */
  upstreams: z.array(upstreamSchema({ name: z.string().min(1) })).min(1).optional(),
  /** the one grant a stdio gateway serves; over HTTP each connection presents its own, and this is not needed */
  grantFile: z.string().optional(),
  trustedPrincipalKeys: z.array(z.string()).min(1),
  /**
   * over HTTP, the origins of the browser pages the gateway serves, e.g. ["https://app.example.com"]. A request with any
   * other Origin header gets 403, and with none listed so does every request that has one. A request without Origin is served
   */
  allowedOrigins: z.array(z.string().refine((o) => {
    try {
      const u = new URL(o);
      return (u.protocol === "http:" || u.protocol === "https:") && !u.username && !u.password && u.pathname === "/" && !u.search && !u.hash;
    } catch {
      return false;
    }
  }, { message: "an origin is http or https, a host, and a port if it is not the default, with no path, query, or credentials" }).transform((o) => new URL(o).origin)).optional(),
  /**
   * over HTTP, the Host values the gateway serves, each host or host:port (e.g. "gateway.example.com"), checked on any bind.
   * Without it, the Host is checked only on a loopback bind, where 127.0.0.1, localhost, and [::1] at the gateway's port are served
   */
  allowedHosts: z.array(z.string().refine((h) => /^(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(:\d+)?$/i.test(h) && URL.canParse(`http://${h}`), { message: "a Host is a name or an address, and a port if clients send one, with no scheme, path, wildcard, or spaces" }).transform(normalizeAuthority)).min(1, "list at least one Host, or leave allowedHosts out").optional(),
  /** over HTTP, a connection may present a JWT access token from this authorisation server in place of a grant */
  oauth: OAuthSchema.optional(),
  /** where each user's own credential for an upstream is kept, encrypted, for the upstreams with `credential.vault` */
  vault: strict({
    /** the directory, relative to the config file; created owner-only, and kept apart from receiptsDir */
    dir: z.string().min(1),
    /** the environment variable holding the key: 32 bytes as 64 hex digits or base64; read at startup, never in the file */
    keyEnv: z.string().min(1),
    /** variables holding earlier keys, used only to open entries written under them */
    previousKeyEnvs: z.array(z.string().min(1)).optional(),
  }).optional(),
  /** the policy file: Cedar, or Rego when it ends in .rego (compiled with the opa binary on PATH when it loads) */
  policyFile: z.string().optional(),
  /** an OPA server that decides each call instead of a local file; its package defines allow and deny, as a .rego file does */
  opa: strict({
    url: z.string().url(),
    /** the package path under /v1/data whose allow and deny rules decide; default agentcustody */
    decision: z.string().min(1).regex(/^[A-Za-z_][A-Za-z0-9_]*([./][A-Za-z_][A-Za-z0-9_]*)*$/, "a package path such as agentcustody or authz/agents").optional(),
    tokenEnv: z.string().min(1).optional(),
    /** milliseconds one decision may take before the call is denied; default 2000 */
    timeoutMs: z.number().int().positive().optional(),
  }).optional(),
  /** an OpenID AuthZEN service that decides each call instead of a local file, asked at its access evaluation endpoint */
  authzen: strict({
    /** the access evaluation endpoint, e.g. https://pdp.example.com/access/v1/evaluation */
    url: z.string().url(),
    tokenEnv: z.string().min(1).optional(),
    /** milliseconds one decision may take, the answer included, before the call is denied; default 2000 */
    timeoutMs: z.number().int().positive().optional(),
    /** the service's public key file: only an answer it signed for the call counts, and the decision is attested */
    keyFile: z.string().min(1).optional(),
  }).optional(),
  facts: z.array(FactSchema).default([]),
  /**
   * Consequential tools, by name or "*" for all: before forwarding one of these, the gateway commits a signed
   * authorization to the log and refuses the call if the log will not take it. Evidence then precedes the side effect.
   */
  precommit: z.array(z.string().min(1)).default([]),
  /** with a remote log, refuse to start when precommit is empty; without it the gateway only warns */
  requirePrecommit: z.boolean().optional(),
  /**
   * Strict mode: every tool is precommitted, the log must be remote, hash-only, and pinned, and no receipt goes to the
   * outbox. A call is forwarded only once its authorization is in a log the operator does not run, and every receipt says
   * `issuer.strict`, so a verifier can require it.
   */
  strict: z.boolean().optional(),
  /** Tools that require a signed, unexpired, single-use approval, in every mode; "*" covers all agent calls. */
  approvals: ApprovalsSchema.optional(),
  /** Durable idempotency, daily budget reservations, and provider reconciliation for financial operations. */
  operations: OperationsSchema.optional(),
  /**
   * Counts recent calls by agent and by tool and gives them to the policy as `context.rate`. A call that would take a
   * count past a limit here is refused before the policy, in every mode. `tools` names a tool, or "*" for each tool
   * without an entry of its own. With `{}` the gateway counts the calls and refuses none.
   */
  rateLimits: strict({ agent: RateLimitSchema.optional(), tools: z.record(z.string().min(1), RateLimitSchema).optional() }).optional(),
  /**
   * Tools that only a tested build of an agent may call, in every mode; "*" covers all agent calls. The grant names the
   * build's fingerprint, and `dir` holds the signed test results (`agent-custody build attest`), read on every call.
   */
  testedBuilds: strict({ tools: z.array(z.string().min(1)).min(1), evaluatorKeys: z.array(z.string().min(1)).min(1), dir: z.string().min(1) }).optional(),
  /**
   * The tool definitions a person reviewed, as `agent-custody tools pin` writes them. A tool that an upstream lists
   * otherwise than the file has it, or that the file does not have, is not offered, and a call to it is denied, in every
   * mode. Read at start, as the definitions are.
   */
  toolPins: z.string().min(1).optional(),
  /** a JSON file listing digests of revoked grant envelopes (`agent-custody revoke` appends to it); re-read whenever it changes, checked on every call */
  revokedGrants: z.string().min(1).optional(),
  /** private evidence: what the receipt file carries of each tool's arguments, result, and facts */
  capture: CaptureSchema.optional(),
  /** the environment variable holding the 32-byte key (hex or base64) that encrypts withheld fields in mode encrypted; read at startup, never in the file */
  captureKeyEnv: z.string().min(1).optional(),
  /**
   * Per tool: the policy decides a second time, on the upstream's result, before the agent gets it. On a deny the agent
   * gets an error, or with `redact` the result without the fields at those dot paths, when the policy allows what is left.
   */
  resultPolicy: z.record(z.string().min(1), strict({
    redact: z.array(z.string().min(1).max(512).refine((path) => path.split(".").every((part) => part.length > 0), { message: "a redact path must have nonempty dot-separated parts" })).min(1).optional(),
  })).optional(),
  /** content checks on each call's arguments, and on the result of each tool in resultPolicy: on unless `enabled` is false */
  contentChecks: ContentChecksSchema.optional(),
  /**
   * "enforce" (the default when absent) denies what the policy denies. "observe" forwards every call the grant and required human approval allow and records the
   * decision the policy would have made, with `enforced: false` on the receipt: the way to run a new policy against
   * real traffic before turning it on. A log that refuses a consequential call's authorization does not withhold the
   * call in observe mode; it is printed.
   */
  mode: z.enum(["enforce", "observe"]).optional(),
  receiptsDir: z.string(),
  logFile: z.string().optional(),
  log: LogSchema.optional(),
  otel: OtelSchema.optional(),
  splunk: SplunkSchema.optional(),
}).refine(hasOneLog, oneLog).refine((c) => (c.upstream ? 1 : 0) + (c.upstreams ? 1 : 0) === 1, { message: "exactly one of upstream or upstreams is required" })
  .refine((c) => (c.policyFile ? 1 : 0) + (c.opa ? 1 : 0) + (c.authzen ? 1 : 0) === 1, { message: "exactly one of policyFile, opa, or authzen is required" })
  // a key fetched from the log itself proves nothing about a log that is dishonest from the start, so a remote log that
  // gates consequential calls must have its keys pinned in the config (issue #99)
  .refine((c) => !c.log || (!c.precommit.length && !c.operations) || !!c.log.keys?.length, { message: "precommit with a remote log needs log.keys: the log's public key files, pinned, to check its answer before a consequential call is forwarded" })
  .superRefine((c, ctx) => { if (c.strict) for (const message of strictRefusals(c)) ctx.addIssue({ code: "custom", path: ["strict"], message }); })
  .refine((c) => !c.requirePrecommit || !c.log || c.precommit.length > 0 || !!c.strict, { message: "requirePrecommit is set and precommit is empty: name the consequential tools in precommit, or [\"*\"]" })
  .refine((c) => !c.operations || !c.facts.some((fact) => c.operations!.tools.some((tool) => tool.tool === fact.tool)), { message: "a fact lookup cannot invoke a financial operation tool" })
  // a retry of a financial operation answers with the stored result, which no decision on the result would see
  .refine((c) => !c.operations || !c.operations.tools.some((tool) => c.resultPolicy && Object.hasOwn(c.resultPolicy, tool.tool)), { message: "resultPolicy cannot name a financial operation tool: a retry answers with the stored result" })
  .refine((c) => !c.authzen || !Object.keys(c.resultPolicy ?? {}).length, { message: "resultPolicy needs policyFile or opa: an AuthZEN service decides the call, and the gateway does not ask it about the result" })
  // a fact lookup's answer goes into the policy's context and the receipt's facts, where no decision on the result sees it
  .superRefine((c, ctx) => {
    for (const fact of c.facts) if (c.resultPolicy && Object.hasOwn(c.resultPolicy, fact.tool)) ctx.addIssue({ code: "custom", path: ["resultPolicy", fact.tool], message: `fact "${fact.name}" looks up ${fact.tool}: its answers reach receipts as a fact, which no decision on the result sees; use a capture rule to keep them out of receipts` });
  })
  .superRefine((c, ctx) => {
    for (const fact of c.facts) if (fact.name === ARGS_FINDINGS || fact.name === RESULT_FINDINGS) ctx.addIssue({ code: "custom", path: ["facts"], message: `the fact names ${ARGS_FINDINGS} and ${RESULT_FINDINGS} are the content checks' own: rename the fact` });
  })
  // the IdP's token carries the action's digest unsalted, which would confirm a guess of withheld arguments
  .refine((c) => !(c.approvals?.tools ?? []).some((t) => t.idp && (t.tool === "*" ? Object.values(c.capture ?? {}).some(privateRule) : privateRule(ownRule(c.capture, t.tool)) || privateRule(ownRule(c.capture, "*")))), { message: "a tool under an approval through the IdP takes no capture rule that withholds: the IdP's token carries the action's digest", path: ["approvals"] })
  .refine((c) => !!c.oauth || !upstreamsOf(c).some((u) => !!credentialOf(u)?.exchange), { message: "an upstream's credential.exchange needs oauth: the caller's access token is exchanged at that issuer's token endpoint" })
  .refine((c) => !!c.oauth || !upstreamsOf(c).some((u) => !!credentialOf(u)?.vault), { message: "an upstream's credential.vault needs oauth: the vault keeps a credential for the subject of the caller's access token" })
  .refine((c) => !!c.vault || !upstreamsOf(c).some((u) => !!credentialOf(u)?.vault), { message: "an upstream's credential.vault needs vault: the directory and the key of the gateway's vault" });
export type GatewayConfig = z.infer<typeof GatewayConfigSchema>;
export type VaultConfig = NonNullable<GatewayConfig["vault"]>;
export type VaultOAuthConfig = z.infer<typeof VaultOAuthSchema>;
export type FactConfig = z.infer<typeof FactSchema>;

/** Loads a config file and resolves every path relative to the file's directory. */
export function loadConfig(path: string): GatewayConfig {
  const cfg = readConfig(GatewayConfigSchema, path);
  const base = dirname(resolve(path));
  const r = (p: string) => resolve(base, p);
  return {
    ...cfg,
    identity: { keyFile: r(cfg.identity.keyFile) },
    ...(cfg.grantFile ? { grantFile: r(cfg.grantFile) } : {}),
    trustedPrincipalKeys: cfg.trustedPrincipalKeys.map(r),
    ...(cfg.policyFile ? { policyFile: r(cfg.policyFile) } : {}),
    ...(cfg.authzen?.keyFile ? { authzen: { ...cfg.authzen, keyFile: r(cfg.authzen.keyFile) } } : {}),
    ...(cfg.contentChecks?.engine ? { contentChecks: { ...cfg.contentChecks, engine: { ...cfg.contentChecks.engine, keyFile: r(cfg.contentChecks.engine.keyFile) } } } : {}),
    receiptsDir: r(cfg.receiptsDir),
    ...(cfg.vault ? { vault: { ...cfg.vault, dir: r(cfg.vault.dir) } } : {}),
    ...(cfg.logFile ? { logFile: r(cfg.logFile) } : {}),
    ...(cfg.log?.keys ? { log: { ...cfg.log, keys: cfg.log.keys.map(r) } } : {}),
    ...(cfg.revokedGrants ? { revokedGrants: r(cfg.revokedGrants) } : {}),
    ...(cfg.approvals ? { approvals: { ...cfg.approvals, trustedKeys: cfg.approvals.trustedKeys.map(r), usedDir: r(cfg.approvals.usedDir), ...(cfg.approvals.requests ? { requests: { dir: r(cfg.approvals.requests.dir) } } : {}) } } : {}),
    ...(cfg.toolPins ? { toolPins: r(cfg.toolPins) } : {}),
    ...(cfg.testedBuilds ? { testedBuilds: { ...cfg.testedBuilds, evaluatorKeys: cfg.testedBuilds.evaluatorKeys.map(r), dir: r(cfg.testedBuilds.dir) } } : {}),
    ...(cfg.operations ? { operations: { ...cfg.operations, database: r(cfg.operations.database) } } : {}),
  };
}

/** One route of the door: a name the policy sees as the action, and what arrives there. `path` is exact, a prefix when it ends in `/*`, or `*` for anything. The first route that matches wins. */
const DoorRouteSchema = strict({
  name: z.string().min(1),
  /** methods this route covers; default every method */
  methods: z.array(z.enum(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])).min(1).optional(),
  path: z.string().min(1).regex(/^(\*|\/[^*]*(\/\*)?)$/, "a path is exact (/refunds), a prefix (/api/*), or *"),
});
export type DoorRouteConfig = z.infer<typeof DoorRouteSchema>;

/**
 * The door: a reverse proxy in front of a business's own website, API, or forms. Every arrival is classified (verified,
 * claimed, or unknown), decided by the Cedar policy per route, forwarded to the origin or refused, and receipted either
 * way. The origin's credentials, if any, come from the environment through headerEnv, never from the file or the caller.
 */
export const DoorConfigSchema = strict({
  version: ConfigVersionSchema,
  identity: strict({ keyFile: z.string() }),
  /** where allowed requests go: the site or API the door stands in front of. The proxy needs it unless `authz` is set; the in-process door (`door-app.ts`) passes the request to the app instead and refuses a config that names one */
  origin: strict({
    url: z.string().url(),
    headers: z.record(z.string(), z.string()).optional(),
    headerEnv: z.record(z.string(), z.string().min(1)).optional(),
    timeoutMs: z.number().int().positive().default(30_000),
  }).optional(),
  /** answer nginx `auth_request` and Envoy `ext_authz` checks instead of relaying: 200 with the receipt headers or 403, from `X-Original-Method` and `X-Original-URI`. The door never sees the body or the origin's answer */
  authz: z.boolean().optional(),
  routes: z.array(DoorRouteSchema).default([]),
  /** the action name for an arrival no route matches; default "other" */
  unmatchedRoute: z.string().min(1).default("other"),
  /** principal keys whose grants the door accepts as a passport: an arrival carrying one of their grants, in scope for its route, is `verified` */
  trustedPrincipalKeys: z.array(z.string()).default([]),
  /** an arrival may present a JWT access token from this authorisation server in place of a grant: one in scope for its route is `verified`. The door then keeps any Bearer JWT in Authorization for itself and does not relay it */
  oauth: OAuthSchema.optional(),
  /** agent registry keys (the key document at the registry's /.well-known/agent-custody-registry.json): an arrival that presents a passport one of them signed, and signs the request with the did:key the passport names, is `verified`. Needs `webBotAuth`, which checks the signature */
  trustedRegistryKeys: z.array(z.union([z.string().min(1), strict({ key: z.string().min(1), registry: z.string().url().refine((u) => /^https?:\/\//.test(u), { message: "registry is an http(s) URL" }) })])).default([]),
  /** a JSON file listing digests of revoked grant envelopes, the same file and format as the gateway's (`agent-custody revoke --config door.json` appends to it); re-read whenever it changes, checked on every arrival. A grant it lists, or one whose chain it lists, is `revoked` */
  revokedGrants: z.string().min(1).optional(),
  /** a JSON file of the site's named admission lists (`{ "lists": { "partners": [ { "registry", "agentId" } | { "erc8004": { "agentRegistry", "agentId" }, "registry"? } | { "agent" } ] } }`); re-read whenever it changes. The names of the lists a verified arrival's agent is on are `arrival.admission.lists` */
  admissionLists: z.string().min(1).optional(),
  policyFile: z.string(),
  /** "enforce" (default) refuses what the policy denies; "observe" forwards everything and records the decision with `enforced: false` */
  mode: z.enum(["enforce", "observe"]).optional(),
  /** behind a reverse proxy you run: the arrival's address is the last in X-Forwarded-For, the one that proxy appended, and the client-address headers are relayed as it sent them */
  trustProxy: z.boolean().optional(),
  /** the largest request body the door relays; a larger one is refused with 413 and receipted. Default 1 MiB */
  maxBodyBytes: z.number().int().positive().default(1024 * 1024),
  /** the largest origin response the door relays; a larger one is recorded by size and the client gets 502. Default 32 MiB */
  maxResponseBytes: z.number().int().positive().default(32 * 1024 * 1024),
  /** arrivals handled at once; past this the next is answered 503 before its body is read, and not receipted. Default 256 */
  maxInFlight: z.number().int().positive().default(256),
  /** how long the door waits for the whole request body; past it, 408 and a receipt. Default 30 seconds, for each MiB of maxBodyBytes */
  bodyTimeoutMs: z.number().int().positive().max(2_147_483_647).optional(),
  /** arrivals from one address (one /64 for IPv6) whose body the door is still waiting for; past this the next with a body is answered 503. Default a quarter of maxInFlight */
  maxBodiesPerAddress: z.number().int().positive().optional(),
  /** routes whose arrivals are committed to the log before they are relayed whatever the method, or ["*"]; every arrival whose method is not GET, HEAD, or OPTIONS is committed regardless */
  precommit: z.array(z.string().min(1)).default([]),
  /** the human branch: a Turnstile or hCaptcha token an arrival sends in `header` is verified with the provider, and the outcome is the arrival's `challenge` signal */
  challenge: strict({
    provider: z.enum(["turnstile", "hcaptcha"]),
    /** the public site key, given back to a refused arrival so a page can render the widget */
    siteKey: z.string().min(1),
    /** the environment variable holding the provider's secret key */
    secretEnv: z.string().min(1),
    header: z.string().min(1).default("x-agent-custody-challenge"),
    timeoutMs: z.number().int().positive().default(5_000),
    /** the hostnames of the pages that render the widget; a token the provider issued on any other host fails */
    hostnames: z.array(z.string().min(1).transform((h) => h.toLowerCase())).min(1),
    /** the widget's action (Turnstile only); when set, a token issued for another action fails */
    action: z.string().min(1).optional(),
    /** checks with the provider at once; an arrival past this is `unavailable`, never relayed on a pass it did not get. Default 64 */
    maxInFlight: z.number().int().positive().default(64),
  }).refine((c) => !c.action || c.provider === "turnstile", { message: "challenge.action is a Turnstile field; hCaptcha does not report an action" }).optional(),
  /**
   * Web Bot Auth: an RFC 9421 signature tagged `web-bot-auth`, Ed25519, checked against the key the `Signature-Agent`
   * origin publishes at /.well-known/http-message-signatures-directory. The door fetches only the directories of `agents`,
   * so an arrival cannot point it at a URL of its choosing.
   */
  webBotAuth: strict({
    /** the signature agents whose directories the door fetches, as https origins (`https://crawler.example`). Empty when the door checks only did:key signatures, for a grant or a passport */
    agents: z.array(z.string().refine((u) => { try { return agentOrigin(u) === new URL(u).origin; } catch { return false; } }, { message: "a signature agent is an https origin, with no path, query, or credentials" }).transform((u) => new URL(u).origin)).default([]),
    /** the authorities (host, or host:port) this door serves; a signature must cover `@authority` and name one of them */
    authorities: z.array(z.string().min(1).transform(normalizeAuthority)).min(1),
    /** refuse a signature without a nonce; with one, a signature serves one request. Default true */
    requireNonce: z.boolean().default(true),
    /** the longest after `created` a signature is accepted, whatever its `expires`. Default 300 */
    maxAgeSeconds: z.number().int().positive().default(300),
    /** how far the signer's clock may be from the door's. Default 60 */
    clockSkewSeconds: z.number().int().nonnegative().default(60),
    /** one directory fetch's budget. Default 3000 */
    timeoutMs: z.number().int().positive().default(3_000),
    /** the largest directory the door reads. Default 64 KiB */
    maxDirectoryBytes: z.number().int().positive().default(64 * 1024),
    /** how long a fetched directory is kept; a failed fetch is retried after 30 s. Default 300 */
    cacheSeconds: z.number().int().positive().default(300),
    /** nonces remembered at once; past this a signature is `unavailable`. Default 100000 */
    maxNonces: z.number().int().positive().default(100_000),
  }).optional(),
  /**
   * A partner detection engine (Cloudflare Bot Management, HUMAN, DataDome, behind an adapter that holds a signing key):
   * the door asks it about each arrival on `routes`, naming the receipt it is writing, and the engine signs its verdict
   * for that receipt. Only a verdict whose signature verifies under `keyFile` reaches the policy, as
   * `context.facts.partner`, and the receipt records it as attested.
   */
  partner: strict({
    /** the engine's name; the signed verdict must name the same engine */
    engine: z.string().min(1).max(64),
    /** where the door POSTs its question about an arrival */
    url: z.string().url(),
    /** the engine's Ed25519 public key file; the verdict's signature must verify under it */
    keyFile: z.string(),
    /** the route names whose arrivals the engine is asked about, or ["*"] */
    routes: z.array(z.string().min(1)).min(1),
    /** one question's budget, the answer's body included. Default 1500 */
    timeoutMs: z.number().int().positive().default(1_500),
    /**
     * When no verified verdict is had (the engine is unreachable, slow, busy, or answers with a bad signature or a
     * verdict for another arrival): "deny" (default) refuses the arrival with 503, whatever the policy says; "absent"
     * leaves the `partner` fact out, so the policy decides without it and a rule that requires it denies. Never allow.
     */
    onFailure: z.enum(["deny", "absent"]).default("deny"),
    /** questions waiting on the engine at once; an arrival past this has no verdict (`unavailable`). Default 64 */
    maxInFlight: z.number().int().positive().default(64),
    /** the largest answer the door reads. Default 16 KiB */
    maxResponseBytes: z.number().int().positive().default(16 * 1024),
  }).optional(),
  /**
   * The door's own behavioural and fingerprint signals (door-signals.ts): the header fingerprint, the TLS fingerprint,
   * the pace, the navigation, and the form report. Present, even empty, it adds `fingerprint` and `behaviour` to the
   * arrival fact. They are signals for the policy to read; the door refuses nothing because of them.
   */
  behaviour: strict({
    /**
     * The request header in which your proxy puts the client's JA4 TLS fingerprint. The proxy must overwrite the
     * header on every request, or a client can send its own. Needs `trustProxy`
     */
    tlsHeader: z.string().regex(/^[A-Za-z0-9-]{1,64}$/, "a header name has letters, digits, and hyphens").transform((h) => h.toLowerCase()).optional(),
  }).optional(),
  receiptsDir: z.string(),
  logFile: z.string().optional(),
  log: LogSchema.optional(),
  otel: OtelSchema.optional(),
  splunk: SplunkSchema.optional(),
  capture: CaptureSchema.optional(),
  captureKeyEnv: z.string().min(1).optional(),
}).refine(hasOneLog, oneLog).refine((c) => new Set(c.routes.map((r) => r.name)).size === c.routes.length, { message: "route names must be unique" })
  .refine((c) => !c.behaviour?.tlsHeader || c.trustProxy, { path: ["behaviour", "tlsHeader"], message: "behaviour.tlsHeader needs trustProxy: true, since only a proxy in front of the door sees the TLS handshake; without one the header is the client's" })
  .refine((c) => !c.partner || c.partner.routes.every((r) => r === "*" || r === c.unmatchedRoute || c.routes.some((x) => x.name === r)), { message: "partner.routes names a route the door does not have" })
  .refine((c) => !c.authz || c.trustProxy, { message: "authz needs trustProxy: true, since every check comes from the proxy and the arrival's address is the last in its X-Forwarded-For" })
  .refine((c) => !c.log || !!c.log.keys?.length, { message: "a remote log needs log.keys: the log's public key files, pinned, to check its answer before a request is relayed" });
export type DoorConfig = z.infer<typeof DoorConfigSchema>;

/** A trusted registry key's file and, when the entry binds it, the one registry URL its passports may name. */
export const registryKeyEntry = (e: DoorConfig["trustedRegistryKeys"][number]): { key: string; registry?: string } => (typeof e === "string" ? { key: e } : e);

/**
 * The egress witness: a forward proxy in the agent's network path for every connection that does not go to the gateway.
 * Each agent proves who it is with its own proxy credential (`Proxy-Authorization: Basic`, id and secret); the secret
 * comes from the environment, never from the file. The Cedar policy decides per destination, and every connection,
 * relayed or refused, is receipted. It records where traffic went, never what was sent: there is no TLS interception.
 */
export const EgressConfigSchema = strict({
  version: ConfigVersionSchema,
  identity: strict({ keyFile: z.string() }),
  /** the agents the witness knows, each with the environment variable that holds its proxy secret */
  agents: z.array(strict({ id: z.string().min(1).max(200).regex(/^[^:\s]+$/, "an agent id has no colon or whitespace: Basic credentials split at the first colon"), secretEnv: z.string().min(1) })).min(1),
  policyFile: z.string(),
  /** "enforce" (default) refuses what the policy denies; "observe" relays every connection from a known agent, whatever the policy says, and records the decision with `enforced: false` */
  mode: z.enum(["enforce", "observe"]).optional(),
  /** the internal addresses the witness may dial when an agent writes one as a literal, each an IP address or a CIDR range. Default none, in both modes: observe mode does not open one, and neither does a rule. A host name is never dialled at an internal address, listed here or not */
  internalAddresses: z.array(z.string().refine(isAddressRange, { message: "an entry is an IP address or a CIDR range, such as 10.20.0.5 or 10.20.0.0/16" })).default([]),
  /** how long the witness waits for the destination to accept the connection. Default 10 s */
  connectTimeoutMs: z.number().int().positive().default(10_000),
  /** a relayed connection with no bytes either way for this long is closed. Default 5 minutes */
  idleTimeoutMs: z.number().int().positive().default(300_000),
  /** connections handled at once; past this the next is answered 503 and is not relayed or receipted. Default 256 */
  maxInFlight: z.number().int().positive().default(256),
  receiptsDir: z.string(),
  logFile: z.string().optional(),
  log: LogSchema.optional(),
  otel: OtelSchema.optional(),
  splunk: SplunkSchema.optional(),
}).refine(hasOneLog, oneLog).refine((c) => new Set(c.agents.map((a) => a.id)).size === c.agents.length, { message: "agent ids must be unique" });
export type EgressConfig = z.infer<typeof EgressConfigSchema>;

export function loadEgressConfig(path: string): EgressConfig {
  const cfg = readConfig(EgressConfigSchema, path);
  const base = dirname(resolve(path));
  const r = (p: string) => resolve(base, p);
  return {
    ...cfg,
    identity: { keyFile: r(cfg.identity.keyFile) },
    policyFile: r(cfg.policyFile),
    receiptsDir: r(cfg.receiptsDir),
    ...(cfg.logFile ? { logFile: r(cfg.logFile) } : {}),
    ...(cfg.log?.keys ? { log: { ...cfg.log, keys: cfg.log.keys.map(r) } } : {}),
  };
}

export function loadDoorConfig(path: string): DoorConfig {
  const cfg = readConfig(DoorConfigSchema, path);
  const base = dirname(resolve(path));
  const r = (p: string) => resolve(base, p);
  return {
    ...cfg,
    identity: { keyFile: r(cfg.identity.keyFile) },
    trustedPrincipalKeys: cfg.trustedPrincipalKeys.map(r),
    trustedRegistryKeys: cfg.trustedRegistryKeys.map((e) => (typeof e === "string" ? r(e) : { ...e, key: r(e.key) })),
    ...(cfg.revokedGrants ? { revokedGrants: r(cfg.revokedGrants) } : {}),
    ...(cfg.admissionLists ? { admissionLists: r(cfg.admissionLists) } : {}),
    policyFile: r(cfg.policyFile),
    receiptsDir: r(cfg.receiptsDir),
    ...(cfg.logFile ? { logFile: r(cfg.logFile) } : {}),
    ...(cfg.log?.keys ? { log: { ...cfg.log, keys: cfg.log.keys.map(r) } } : {}),
    ...(cfg.partner ? { partner: { ...cfg.partner, keyFile: r(cfg.partner.keyFile) } } : {}),
  };
}

/**
 * An ACS Guardian: answers OWASP Agent Control Standard `steps/toolCallRequest` and `steps/toolCallResult` with the
 * Cedar policy's decision, and receipts each decision. The agent ids on the wire are claimed: nothing checks them.
 */
export const AcsGuardianConfigSchema = strict({
  version: ConfigVersionSchema,
  identity: strict({ keyFile: z.string() }),
  policyFile: z.string(),
  receiptsDir: z.string(),
  logFile: z.string().optional(),
  log: LogSchema.optional(),
}).refine(hasOneLog, oneLog);
export type AcsGuardianConfig = z.infer<typeof AcsGuardianConfigSchema>;

export function loadAcsGuardianConfig(path: string): AcsGuardianConfig {
  const cfg = readConfig(AcsGuardianConfigSchema, path);
  const base = dirname(resolve(path));
  const r = (p: string) => resolve(base, p);
  return {
    ...cfg,
    identity: { keyFile: r(cfg.identity.keyFile) },
    policyFile: r(cfg.policyFile),
    receiptsDir: r(cfg.receiptsDir),
    ...(cfg.logFile ? { logFile: r(cfg.logFile) } : {}),
    ...(cfg.log?.keys ? { log: { ...cfg.log, keys: cfg.log.keys.map(r) } } : {}),
  };
}

export const SdkConfigSchema = strict({
  version: ConfigVersionSchema,
  /** identity the receipts will name; nothing checks it, so it is recorded as claimed */
  agentId: z.string().min(1),
  principalId: z.string().min(1).optional(),
  identity: strict({ keyFile: z.string() }),
  /** optional policy, Cedar or Rego (.rego); when present, wrapped tools and PreToolUse hooks can deny */
  policyFile: z.string().optional(),
  /** "observe" records the policy's decision with `enforced: false` and never blocks; "enforce" (default) blocks a deny */
  mode: z.enum(["enforce", "observe"]).optional(),
  receiptsDir: z.string(),
  logFile: z.string().optional(),
  log: LogSchema.optional(),
  otel: OtelSchema.optional(),
  splunk: SplunkSchema.optional(),
  /** free-text label of the host framework, e.g. "claude-code", "openai-agents" */
  framework: z.string().optional(),
  /** private evidence, as for the gateway */
  capture: CaptureSchema.optional(),
  captureKeyEnv: z.string().min(1).optional(),
}).refine(hasOneLog, oneLog);
export type SdkConfig = z.infer<typeof SdkConfigSchema>;

export function loadSdkConfig(path: string): SdkConfig {
  const cfg = readConfig(SdkConfigSchema, path);
  const base = dirname(resolve(path));
  const r = (p: string) => resolve(base, p);
  return {
    ...cfg,
    identity: { keyFile: r(cfg.identity.keyFile) },
    ...(cfg.policyFile ? { policyFile: r(cfg.policyFile) } : {}),
    receiptsDir: r(cfg.receiptsDir),
    ...(cfg.logFile ? { logFile: r(cfg.logFile) } : {}),
    ...(cfg.log?.keys ? { log: { ...cfg.log, keys: cfg.log.keys.map(r) } } : {}),
  };
}
