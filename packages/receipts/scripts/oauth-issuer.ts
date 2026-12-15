// A stand-in OAuth authorisation server on a loopback port: RFC 8414 metadata, a key set, JWT access tokens (RFC 9068)
// signed with keys of its own, and a token endpoint for one client by the client credentials grant. Shared by the
// tests, the example, and the conformance vectors. It mints test tokens only, and nothing it serves leaves the machine.
// Given a client, its token endpoint also exchanges a token it minted (RFC 8693) for one whose audience the client
// names, with the minted token's client as the actor (`act`).
import { generateKeyPairSync, randomBytes, randomUUID, sign, type KeyObject } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { ACCESS_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT } from "../src/token-exchange.ts";

/** How the token endpoint answers one exchange in place of issuing a token: a status (default 200), a body, headers, and a delay first. */
export interface FixtureAnswer {
  status?: number;
  body?: string;
  headers?: Record<string, string>;
  delayMs?: number;
}

export interface FixtureIssuer {
  /** the issuer identifier, `http://127.0.0.1:<port>`; its tokens carry it as `iss` */
  issuer: string;
  /** the one client of the client credentials grant at the token endpoint, `support-agent`, with a secret made for this server */
  client: { id: string; secret: string };
  /** every path asked for, in order */
  requests: string[];
  /** while true, every path answers 503 */
  down: boolean;
  /** JWKs served in the key set after the issuer's own two */
  extraKeys: Record<string, unknown>[];
  /** answers a path in place of the issuer: a status, headers, and a body, or "hang" to never answer; undefined, the usual answer */
  override: ((path: string) => { status: number; headers?: Record<string, string>; body?: string } | "hang" | undefined) | undefined;
  /**
   * A token for `audience`: subject `user_456`, client `support-agent`, the scope given, an hour long. `claims` and
   * `header` replace or add members; a member set to undefined is left out. `key` signs with the RSA key (the default),
   * the P-256 key, a key that is not in the key set, or any private key (RSA, or EC for an ES header).
   */
  mint(opts?: { scope?: string; claims?: Record<string, unknown>; header?: Record<string, unknown>; key?: "rsa" | "ec" | "stranger" | KeyObject }): string;
  /** every token exchange the token endpoint was asked for, in order: the client that asked, the form it sent, and the token it issued */
  exchanges: { clientId: string; form: Record<string, string>; issued?: string }[];
  /** the lifetime of an exchanged token in seconds, given as `expires_in`; null issues it for an hour and leaves `expires_in` out. Default 300 */
  exchangeSeconds: number | null;
  /** when set, answers an exchange in place of issuing a token, unless it returns undefined */
  answer: ((form: URLSearchParams) => FixtureAnswer | undefined) | undefined;
  close(): Promise<void>;
}

/** A public key as a key set entry. */
export const jwkOf = (key: KeyObject, kid: string, alg: string) => ({ ...key.export({ format: "jwk" }), kid, alg, use: "sig" });

const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
const defined = (o: Record<string, unknown>) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));

/** `client` is the one client whose token exchanges the token endpoint takes; without it, the endpoint takes the client credentials grant only. */
export async function startIssuer(audience: string, opts: { client?: { id: string; secret: string } } = {}): Promise<FixtureIssuer> {
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const stranger = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const requests: string[] = [];
  let issuer = "";
  const state: { down: boolean; extraKeys: Record<string, unknown>[]; override: FixtureIssuer["override"]; exchangeSeconds: number | null; answer: FixtureIssuer["answer"] } = { down: false, extraKeys: [], override: undefined, exchangeSeconds: 300, answer: undefined };
  /** the claims of each token minted here, by token: the subject tokens the token endpoint takes */
  const minted = new Map<string, Record<string, unknown>>();
  const exchanges: FixtureIssuer["exchanges"] = [];
  const signed = (claims: Record<string, unknown>) => {
    const data = `${b64({ alg: "RS256", typ: "at+jwt", kid: "rsa-1" })}.${b64(claims)}`;
    return `${data}.${sign("sha256", Buffer.from(data), rsa.privateKey).toString("base64url")}`;
  };
  const client = { id: "support-agent", secret: randomBytes(16).toString("hex") };
  const server: Server = createServer((req, res) => {
    const path = req.url ?? "/";
    requests.push(path);
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    const answer = state.override?.(path);
    if (answer === "hang") return;
    if (answer) {
      res.writeHead(answer.status, answer.headers ?? { "content-type": "application/json" });
      return res.end(answer.body ?? "");
    }
    if (state.down) return send(503, { error: "temporarily_unavailable" });
    // an MCP client's schema requires an authorization endpoint and response types; only the token endpoint answers
    if (path === "/.well-known/oauth-authorization-server") return send(200, { issuer, jwks_uri: `${issuer}/jwks`, token_endpoint: `${issuer}/token`, scopes_supported: ["tools:customer.lookup", "tools:stripe.refund"], authorization_endpoint: `${issuer}/authorize`, response_types_supported: [], grant_types_supported: ["client_credentials", ...(opts.client ? [TOKEN_EXCHANGE_GRANT] : [])], token_endpoint_auth_methods_supported: ["client_secret_basic"] });
    if (path === "/jwks") return send(200, { keys: [jwkOf(rsa.publicKey, "rsa-1", "RS256"), jwkOf(ec.publicKey, "ec-1", "ES256"), ...state.extraKeys] });
    if (path === "/token" && req.method === "POST") {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", async () => {
        const params = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
        const basic = /^basic (.+)$/i.exec(req.headers.authorization ?? "")?.[1];
        const exchanger = params.get("grant_type") === TOKEN_EXCHANGE_GRANT ? opts.client : undefined;
        if (exchanger) {
          const [id, secret] = Buffer.from(basic ?? "", "base64").toString().split(":").map((v) => decodeURIComponent(v.replaceAll("+", " ")));
          const asked: FixtureIssuer["exchanges"][number] = { clientId: id ?? "", form: Object.fromEntries(params) };
          exchanges.push(asked);
          const given = state.answer?.(params);
          if (given) {
            await new Promise((resolve) => setTimeout(resolve, given.delayMs ?? 0));
            if (res.destroyed) return;
            res.writeHead(given.status ?? 200, { "content-type": "application/json", ...given.headers });
            return void res.end(given.body ?? "");
          }
          if (id !== exchanger.id || secret !== exchanger.secret) return send(401, { error: "invalid_client" });
          if (params.get("subject_token_type") !== ACCESS_TOKEN_TYPE) return send(400, { error: "invalid_request" });
          const subject = minted.get(params.get("subject_token") ?? "");
          if (!subject || (subject.exp as number) * 1000 <= Date.now()) return send(400, { error: "invalid_grant" });
          const target = params.get("audience");
          if (!target) return send(400, { error: "invalid_target" });
          const now = Math.floor(Date.now() / 1000);
          const lifetime = state.exchangeSeconds;
          const token = signed({ iss: issuer, aud: target, sub: subject.sub, client_id: exchanger.id, act: { sub: subject.client_id }, scope: params.get("scope") ?? subject.scope, iat: now, exp: now + (lifetime ?? 3600), jti: randomUUID() });
          asked.issued = token;
          return send(200, { access_token: token, issued_token_type: ACCESS_TOKEN_TYPE, token_type: "Bearer", ...(lifetime === null ? {} : { expires_in: lifetime }) });
        }
        const [id, secret] = basic ? Buffer.from(basic, "base64").toString("utf8").split(":") : [];
        if (id !== client.id || secret !== client.secret) return send(401, { error: "invalid_client" });
        if (params.get("grant_type") !== "client_credentials") return send(400, { error: "unsupported_grant_type" });
        // the token is for the resource the client names (RFC 8707), with the scope it asked for
        const scope = params.get("scope") ?? "";
        send(200, { access_token: fixture.mint({ scope, claims: { aud: params.get("resource") ?? audience } }), token_type: "Bearer", expires_in: 3600, scope });
      });
      return;
    }
    send(404, { error: "not found" });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const fixture: FixtureIssuer = {
    issuer,
    client,
    requests,
    get down() {
      return state.down;
    },
    set down(v: boolean) {
      state.down = v;
    },
    get extraKeys() {
      return state.extraKeys;
    },
    set extraKeys(v: Record<string, unknown>[]) {
      state.extraKeys = v;
    },
    get override() {
      return state.override;
    },
    set override(v: FixtureIssuer["override"]) {
      state.override = v;
    },
    exchanges,
    get exchangeSeconds() {
      return state.exchangeSeconds;
    },
    set exchangeSeconds(v: number | null) {
      state.exchangeSeconds = v;
    },
    get answer() {
      return state.answer;
    },
    set answer(v: FixtureIssuer["answer"]) {
      state.answer = v;
    },
    mint(opts = {}) {
      const now = Math.floor(Date.now() / 1000);
      const ecKey = opts.key === "ec";
      const header = defined({ alg: ecKey ? "ES256" : "RS256", typ: "at+jwt", kid: ecKey ? "ec-1" : "rsa-1", ...opts.header });
      const claims = defined({ iss: issuer, aud: audience, sub: "user_456", client_id: "support-agent", scope: opts.scope ?? "customer.lookup", iat: now, exp: now + 3600, jti: randomUUID(), ...opts.claims });
      const data = Buffer.from(`${b64(header)}.${b64(claims)}`);
      const key = opts.key === "ec" ? ec.privateKey : opts.key === "stranger" ? stranger.privateKey : opts.key === undefined || opts.key === "rsa" ? rsa.privateKey : opts.key;
      const signature = header.alg === "none" ? Buffer.alloc(0)
        : key.asymmetricKeyType === "ec" ? sign("sha256", data, { key, dsaEncoding: "ieee-p1363" })
        : sign("sha256", data, key);
      const token = `${data.toString()}.${signature.toString("base64url")}`;
      minted.set(token, claims);
      return token;
    },
    close: () => new Promise<void>((resolve) => {
      server.closeAllConnections?.();
      server.close(() => resolve());
    }),
  };
  return fixture;
}
