// A stand-in OAuth authorisation server on a loopback port: RFC 8414 metadata, a key set, JWT access tokens (RFC 9068)
// signed with keys of its own, and a token endpoint for one client by the client credentials grant. Shared by the
// tests, the example, and the conformance vectors. It mints test tokens only, and nothing it serves leaves the machine.
import { generateKeyPairSync, randomBytes, randomUUID, sign, type KeyObject } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

export interface FixtureIssuer {
  /** the issuer identifier, `http://127.0.0.1:<port>`; its tokens carry it as `iss` */
  issuer: string;
  /** the one client the token endpoint knows, `support-agent`, with a secret made for this server */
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
  close(): Promise<void>;
}

/** A public key as a key set entry. */
export const jwkOf = (key: KeyObject, kid: string, alg: string) => ({ ...key.export({ format: "jwk" }), kid, alg, use: "sig" });

const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
const defined = (o: Record<string, unknown>) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));

export async function startIssuer(audience: string): Promise<FixtureIssuer> {
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const stranger = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const requests: string[] = [];
  let issuer = "";
  const state: { down: boolean; extraKeys: Record<string, unknown>[]; override: FixtureIssuer["override"] } = { down: false, extraKeys: [], override: undefined };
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
    if (path === "/.well-known/oauth-authorization-server") return send(200, { issuer, jwks_uri: `${issuer}/jwks`, token_endpoint: `${issuer}/token`, scopes_supported: ["tools:customer.lookup", "tools:stripe.refund"], authorization_endpoint: `${issuer}/authorize`, response_types_supported: [], grant_types_supported: ["client_credentials"], token_endpoint_auth_methods_supported: ["client_secret_basic"] });
    if (path === "/jwks") return send(200, { keys: [jwkOf(rsa.publicKey, "rsa-1", "RS256"), jwkOf(ec.publicKey, "ec-1", "ES256"), ...state.extraKeys] });
    if (path === "/token" && req.method === "POST") {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const params = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
        const basic = /^basic (.+)$/i.exec(req.headers.authorization ?? "")?.[1];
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
      return `${data.toString()}.${signature.toString("base64url")}`;
    },
    close: () => new Promise<void>((resolve) => {
      server.closeAllConnections?.();
      server.close(() => resolve());
    }),
  };
  return fixture;
}
