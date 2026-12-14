// A stand-in OAuth authorisation server on a loopback port: RFC 8414 metadata, a key set, and JWT access tokens
// (RFC 9068) signed with keys of its own. Shared by the tests, the example, and the conformance vectors. It mints test
// tokens only, and nothing it serves leaves the machine.
import { generateKeyPairSync, randomUUID, sign, type KeyObject } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

export interface FixtureIssuer {
  /** the issuer identifier, `http://127.0.0.1:<port>`; its tokens carry it as `iss` */
  issuer: string;
  /** every path asked for, in order */
  requests: string[];
  /** while true, the metadata and the key set answer 503 */
  down: boolean;
  /**
   * A token for `audience`: subject `user_456`, client `support-agent`, the scope given, an hour long. `claims` and
   * `header` replace or add members; a member set to undefined is left out. `key` signs with the RSA key (the default),
   * the P-256 key, or a key that is not in the key set.
   */
  mint(opts?: { scope?: string; claims?: Record<string, unknown>; header?: Record<string, unknown>; key?: "rsa" | "ec" | "stranger" }): string;
  close(): Promise<void>;
}

const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
const defined = (o: Record<string, unknown>) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));

export async function startIssuer(audience: string): Promise<FixtureIssuer> {
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const stranger = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = (key: KeyObject, kid: string, alg: string) => ({ ...key.export({ format: "jwk" }), kid, alg, use: "sig" });
  const requests: string[] = [];
  let issuer = "";
  const state = { down: false };
  const server: Server = createServer((req, res) => {
    const path = req.url ?? "/";
    requests.push(path);
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (state.down) return send(503, { error: "temporarily_unavailable" });
    if (path === "/.well-known/oauth-authorization-server") return send(200, { issuer, jwks_uri: `${issuer}/jwks`, token_endpoint: `${issuer}/token` });
    if (path === "/jwks") return send(200, { keys: [jwk(rsa.publicKey, "rsa-1", "RS256"), jwk(ec.publicKey, "ec-1", "ES256")] });
    send(404, { error: "not found" });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  return {
    issuer,
    requests,
    get down() {
      return state.down;
    },
    set down(v: boolean) {
      state.down = v;
    },
    mint(opts = {}) {
      const now = Math.floor(Date.now() / 1000);
      const ecKey = opts.key === "ec";
      const header = defined({ alg: ecKey ? "ES256" : "RS256", typ: "at+jwt", kid: ecKey ? "ec-1" : "rsa-1", ...opts.header });
      const claims = defined({ iss: issuer, aud: audience, sub: "user_456", client_id: "support-agent", scope: opts.scope ?? "customer.lookup", iat: now, exp: now + 3600, jti: randomUUID(), ...opts.claims });
      const data = `${b64(header)}.${b64(claims)}`;
      const signature = header.alg === "none" ? Buffer.alloc(0)
        : ecKey ? sign("sha256", Buffer.from(data), { key: ec.privateKey, dsaEncoding: "ieee-p1363" })
        : sign("sha256", Buffer.from(data), opts.key === "stranger" ? stranger.privateKey : rsa.privateKey);
      return `${data}.${signature.toString("base64url")}`;
    },
    close: () => new Promise<void>((resolve) => {
      server.closeAllConnections?.();
      server.close(() => resolve());
    }),
  };
}
