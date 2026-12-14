// A stand-in for PingOne Protect on loopback: the token endpoint and the risk evaluation endpoint as Ping's API
// reference documents them, answering every evaluation with a recorded one. The tests and tutorial 66 run the PingOne
// Protect adapter (pingone-protect.ts) against it; nothing here calls Ping. The pages each field comes from:
//
// [1] Create Risk Evaluation: https://developer.pingidentity.com/pingone-api/protect/risk-evaluations/create-risk-evaluation.html
// [2] Risk evaluations, the data model: https://developer.pingidentity.com/pingone-api/protect/risk-evaluations/index.html
// [3] Reviewing risk evaluations: https://docs.pingidentity.com/pingone/threat_protection_using_pingone_protect/p1_protect_reviewing_risk_evaluations.html
// [4] Token (client_credentials): https://developer.pingidentity.com/pingone-api/auth/openid-connect-oauth-2/token/token-client_credentials-client-secret-post.html
// [5] Token endpoint authentication methods: https://docs.pingidentity.com/pingone/applications/p1_token_endpoint_authentication_methods.html
import { randomBytes, randomUUID } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

export const STANDIN_ENVIRONMENT = "4b2f6c1e-8a3d-4e5f-9b70-1c2d3e4f5a6b";

/**
 * Protect's answer (201) to the adapter's question about one arrival: a browser on the route `api` from 203.0.113.7.
 * Built from the example response of [1]; the ids are made up, and the event is what the adapter sends for that arrival.
 */
export const RECORDED_EVALUATION = {
  // [1]: the links, the id, the environment, and the times
  _links: {
    self: { href: `https://api.pingone.eu/v1/environments/${STANDIN_ENVIRONMENT}/riskEvaluations/9d4c1f7a-2b6e-4d3a-8f15-7e0a9c3b5d21` },
    environment: { href: `https://api.pingone.eu/v1/environments/${STANDIN_ENVIRONMENT}` },
    event: { href: `https://api.pingone.eu/v1/environments/${STANDIN_ENVIRONMENT}/riskEvaluations/9d4c1f7a-2b6e-4d3a-8f15-7e0a9c3b5d21/event` },
  },
  id: "9d4c1f7a-2b6e-4d3a-8f15-7e0a9c3b5d21",
  environment: { id: STANDIN_ENVIRONMENT },
  createdAt: "2026-07-20T14:54:31.331Z",
  updatedAt: "2026-07-20T14:54:31.331Z",
  // [1] echoes the request's event, with completionStatus IN_PROGRESS; these are the fields of [2]'s event data model that the adapter sends
  event: {
    completionStatus: "IN_PROGRESS",
    ip: "203.0.113.7",
    user: { id: "203.0.113.7", name: "203.0.113.7", type: "EXTERNAL" },
    targetResource: { name: "api" },
    flow: { type: "ACCESS" },
    browser: { userAgent: "Mozilla/5.0 (Macintosh)" },
  },
  // [1]: the policy set that judged, the environment's default when the request names none ([2])
  riskPolicySet: { id: "0e7b5a2c-3f4d-4c6b-a1d8-5b9e2f6c7a40", name: "Score-based policy 2" },
  // [1]: the result of its example, verbatim
  result: { level: "LOW", score: 0, source: "AGGREGATED_SCORES", type: "VALUE" },
  // [1]: its example's entries for the predictors that read the address, IP reputation (without the example address's domain) and anonymous network
  details: {
    ipAddressReputation: { score: 0, level: "LOW" },
    anonymousNetworkDetected: false,
    ipRisk: { level: "LOW", type: "IP_REPUTATION" },
    anonymousNetwork: { level: "LOW", type: "ANONYMOUS_NETWORK" },
  },
};

/** [3]: its example's HIGH result, without the recommended action, which Protect gives only for its bot, AitM, email, and traffic predictors ([2]). */
export const HIGH_RESULT = { level: "HIGH", score: 80, source: "AGGREGATED_SCORES", type: "VALUE" };

export interface ProtectStandIn {
  /** stands for both `https://auth.pingone.<region>` and `https://api.pingone.<region>` */
  url: string;
  environmentId: string;
  clientId: string;
  /** minted for this stand-in; the adapter must send it */
  clientSecret: string;
  /** the result every evaluation answers with, `RECORDED_EVALUATION.result` until a test changes it */
  result: Record<string, unknown>;
  /** when set, every evaluation answers this status and no evaluation */
  failWith?: number;
  /** each evaluation request's body, as Protect received it */
  evaluations: unknown[];
  /** how many tokens it issued */
  tokens: number;
  /** refuse every token issued so far, so the next evaluation with one answers 401 */
  revokeTokens(): void;
  close(): Promise<void>;
}

export async function startProtectStandIn(): Promise<ProtectStandIn> {
  const issued = new Set<string>();
  const clientSecret = randomBytes(24).toString("base64url");
  const stand: ProtectStandIn = {
    url: "", environmentId: STANDIN_ENVIRONMENT, clientId: randomUUID(), clientSecret, result: RECORDED_EVALUATION.result, evaluations: [], tokens: 0,
    revokeTokens: () => issued.clear(),
    close: async () => {},
  };
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      const send = (status: number, json: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(json));
      };
      // [4]: POST {{authPath}}/{{envID}}/as/token, grant_type=client_credentials; [5]: client secret basic, the id and secret in the HTTP Basic scheme
      if (req.method === "POST" && req.url === `/${STANDIN_ENVIRONMENT}/as/token`) {
        const basic = `Basic ${Buffer.from(`${stand.clientId}:${clientSecret}`).toString("base64")}`;
        if (req.headers.authorization !== basic || new URLSearchParams(body).get("grant_type") !== "client_credentials") return send(401, { error: "invalid_client" });
        const token = randomBytes(24).toString("base64url");
        issued.add(token);
        stand.tokens++;
        return send(200, { access_token: token, token_type: "Bearer", expires_in: 3600 });
      }
      // [1]: POST {{apiPath}}/v1/environments/{{envID}}/riskEvaluations, Authorization: Bearer
      if (req.method === "POST" && req.url === `/v1/environments/${STANDIN_ENVIRONMENT}/riskEvaluations`) {
        const bearer = /^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1];
        if (!bearer || !issued.has(bearer)) return send(401, { code: "ACCESS_FAILED" });
        let asked: { event?: { ip?: unknown; user?: { id?: unknown; name?: unknown; type?: unknown } } };
        try {
          asked = JSON.parse(body) as typeof asked;
        } catch {
          return send(400, { code: "INVALID_REQUEST" });
        }
        stand.evaluations.push(asked);
        // [2]: ip, user.id, and user.type are required, and an EXTERNAL user needs its name as well
        const user = asked.event?.user;
        if (typeof asked.event?.ip !== "string" || typeof user?.id !== "string" || (user.type !== "EXTERNAL" && user.type !== "PING_ONE") || (user.type === "EXTERNAL" && typeof user.name !== "string")) return send(400, { code: "INVALID_DATA" });
        if (stand.failWith) return send(stand.failWith, { code: "UNEXPECTED_ERROR" });
        return send(201, { ...RECORDED_EVALUATION, result: stand.result });
      }
      send(404, { code: "NOT_FOUND" });
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  stand.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  stand.close = () => {
    server.closeAllConnections();
    return new Promise<void>((r) => server.close(() => r()));
  };
  return stand;
}
