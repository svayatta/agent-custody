// A stand-in site: answers every request with what reached it, including the receipt id and class the proxy added, and
// the credentials, the Host, the forwarded headers, and the name of each header that reached it.
import { createServer } from "node:http";

createServer((req, res) => {
  let bytes = 0;
  req.on("data", (c) => { bytes += c.length; });
  req.on("end", () => {
    console.log(`${req.method} ${req.url} receipt=${req.headers["x-agent-custody-receipt"] ?? "-"}`);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ origin: "reached", method: req.method, path: req.url, bodyBytes: bytes, receipt: req.headers["x-agent-custody-receipt"] ?? null, class: req.headers["x-agent-custody-class"] ?? null, grantHeader: req.headers["x-agent-custody-grant"] ?? null, authorization: req.headers.authorization ?? null, passport: req.headers["x-agent-custody-passport"] ?? null, forwardedFor: req.headers["x-forwarded-for"] ?? null, forwardedProto: req.headers["x-forwarded-proto"] ?? null, forwardedHost: req.headers["x-forwarded-host"] ?? null, host: req.headers.host ?? null, headers: Object.keys(req.headers) }) + "\n");
  });
}).listen(8081, "0.0.0.0");
