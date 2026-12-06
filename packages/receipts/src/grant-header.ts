// How an agent presents a grant over HTTP, shared by the HTTP gateway and the door. Kept apart from both so that a door
// running outside Node (a Worker) can read a grant without loading the gateway.
import type { IncomingHttpHeaders } from "node:http";
import type { Envelope } from "./crypto.ts";

export const GRANT_HEADER = "x-agent-custody-grant";

/** The header value that presents a grant: the DSSE envelope as base64url JSON. Send it as `Authorization: Bearer <value>` or as `X-Agent-Custody-Grant`. */
export function grantHeader(envelope: Envelope): string {
  return Buffer.from(JSON.stringify(envelope)).toString("base64url");
}

export function parseGrantHeader(req: { headers: IncomingHttpHeaders }): Envelope | null {
  const explicit = req.headers[GRANT_HEADER];
  // the scheme is case-insensitive, and any run of spaces or tabs may follow it (RFC 9110)
  const bearer = /^bearer[ \t]+([^ \t]+)/i.exec(req.headers.authorization ?? "")?.[1] ?? "";
  const raw = typeof explicit === "string" && explicit ? explicit : bearer;
  if (!raw) return null;
  try {
    const parsed = JSON.parse(Buffer.from(raw, "base64url").toString("utf8")) as Envelope;
    return parsed && typeof parsed === "object" && typeof parsed.payload === "string" && Array.isArray(parsed.signatures) ? parsed : null;
  } catch {
    return null;
  }
}
