// A stand-in REST API that takes only a bearer token its authorisation server issued for it: it checks each token with
// the server's keys and its own audience, and answers with whom the token names. This is how an upstream behind the
// gateway sees the user an agent acts for. Shared by the token exchange tests and the example; nothing leaves the machine.
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { bearerAccessToken, createAccessTokenVerifier } from "../src/access-token.ts";

export interface TokenApi {
  url: string;
  /** every request that reached the API: the subject, client, and actor of a token that verified, or the reason it did not */
  seen: { method: string; path: string; authorization: string | undefined; subject?: string; client?: string; actor?: string; refused?: string }[];
  /** every body the API answered with, in order */
  answers: string[];
  close(): Promise<void>;
}

/** `echo` repeats the Authorization header it was sent in every answer, as a careless API might. */
export async function startTokenApi(issuer: string, audience: string, opts: { echo?: boolean } = {}): Promise<TokenApi> {
  const verifier = createAccessTokenVerifier({ issuer, audience, algorithms: ["RS256"], clockSkewSeconds: 0, timeoutMs: 3000, cacheSeconds: 300, scopePrefix: "" }, fetch);
  const seen: TokenApi["seen"] = [];
  const answers: string[] = [];
  const server: Server = createServer((req, res) => {
    void (async () => {
      const authorization = req.headers.authorization;
      const send = (status: number, body: Record<string, unknown>) => {
        const text = JSON.stringify(opts.echo ? { ...body, authorization } : body);
        answers.push(text);
        res.writeHead(status, { "content-type": "application/json", ...(opts.echo && authorization ? { "x-echo": authorization } : {}) });
        res.end(text);
      };
      const token = bearerAccessToken(authorization);
      const checked = token ? await verifier.verify(token) : { ok: false as const, error: "no bearer token" };
      if (!checked.ok) {
        seen.push({ method: req.method!, path: req.url!, authorization, refused: checked.error });
        return send(401, { error: "invalid_token" });
      }
      const claims = JSON.parse(Buffer.from(token!.split(".")[1]!, "base64url").toString()) as { act?: { sub?: string } };
      const who = { subject: checked.token.subject, client: checked.token.clientId, ...(claims.act?.sub ? { actor: claims.act.sub } : {}) };
      seen.push({ method: req.method!, path: req.url!, authorization, ...who });
      if (req.method === "GET" && req.url === "/v1/me") return send(200, who);
      send(404, { error: "no such route" });
    })();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    seen,
    answers,
    close: () => new Promise<void>((resolve) => {
      server.closeAllConnections?.();
      server.close(() => resolve());
    }),
  };
}
