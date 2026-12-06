// Linking a registered agent to its ERC-8004 identity. The registry stores a link only when the chain and the token's
// registration file agree with its own entry: the token exists and has an owner, the file is a registration-v1 file,
// active, listing that very token among its registrations and the agent's did:key as a DID service. Anything else is
// refused with the reason, and a stale link is checked again before a passport carries it. The chain is a stand-in
// JSON-RPC endpoint and the file hosts are stand-ins: nothing leaves the machine.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PGlite } from "@electric-sql/pglite";
import { generateKeyPair, type KeyPair } from "../src/crypto.ts";
import { didKeyOf } from "../src/did-key.ts";
import { classifyArrival, type DoorRequest } from "../src/door.ts";
import { createErc8004Resolver, decodeAbiString, ERC8004_REGISTRATION_TYPE, type Erc8004Resolver } from "../src/erc8004.ts";
import { PostgresTenancy } from "../src/log-store.ts";
import { portalHandler, servePortal, type RunningPortal } from "../src/portal.ts";
import { Erc8004LinkSchema } from "../src/erc8004-link.ts";
import { createDelegation } from "../src/delegation.ts";
import { grantHeader } from "../src/gateway-http.ts";
import { PASSPORT_HEADER, passportHeader, REGISTRY_DOCUMENT_PATH, registrationProof, RegistryConflict, RegistryStore, UNTRUSTED_ERC8004, verifyPassport } from "../src/registry.ts";
import { localSigner } from "../src/signer.ts";

const CHAIN = "8453";
const REGISTRY_ADDRESS = "0x0000000000000000000000000000000000008004";
const AGENT_REGISTRY = `eip155:${CHAIN}:${REGISTRY_ADDRESS}`;
const RPC = "https://rpc.example.test/";
const OWNER = "0x00000000000000000000000000000000000000b0";

/** An ABI-encoded `string` return value. */
const abiString = (s: string) => {
  const hex = Buffer.from(s, "utf8").toString("hex");
  return `0x${(32).toString(16).padStart(64, "0")}${(hex.length / 2).toString(16).padStart(64, "0")}${hex.padEnd(Math.ceil(hex.length / 64) * 64, "0")}`;
};
const registration = (o: { did: string; agentId?: string; active?: boolean; type?: string; registry?: string }) => JSON.stringify({
  type: o.type ?? ERC8004_REGISTRATION_TYPE,
  name: "Carted shopper",
  description: "Buys and returns things for Carted's customers",
  image: "https://carted.example/agent.png",
  services: [{ name: "web", endpoint: "https://carted.example/" }, { name: "DID", endpoint: o.did, version: "v1" }],
  x402Support: false,
  active: o.active ?? true,
  registrations: [{ agentId: Number(o.agentId ?? "7"), agentRegistry: o.registry ?? AGENT_REGISTRY }],
  supportedTrust: ["reputation"],
});

/** The stand-in chain: token id → token URI; a token not in the map reverts, as ownerOf does for a token that does not exist. */
function standInChain() {
  const tokens = new Map<string, string>();
  const calls: string[] = [];
  let down = false;
  const fetchRpc: typeof fetch = async (url, init) => {
    if (String(url) !== RPC) return new Response("not stood in", { status: 500 });
    if (down) throw new Error("connect ECONNREFUSED");
    const { method, params } = JSON.parse(String(init?.body)) as { method: string; params: [{ to: string; data: string }, string] };
    calls.push(method);
    const answer = (result: unknown) => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200, headers: { "content-type": "application/json" } });
    if (method === "eth_blockNumber") return answer("0x1a2b3c");
    if (method !== "eth_call" || params[0].to !== REGISTRY_ADDRESS || params[1] !== "0x1a2b3c") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32601, message: "unexpected call" } }));
    const id = BigInt(`0x${params[0].data.slice(10)}`).toString();
    const uri = tokens.get(id);
    if (uri === undefined) return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: 3, message: "execution reverted: ERC721NonexistentToken" } }));
    if (params[0].data.startsWith("0x6352211e")) return answer(`0x${OWNER.slice(2).padStart(64, "0")}`);
    if (params[0].data.startsWith("0xc87b56dd")) return answer(abiString(uri));
    return answer("0x");
  };
  return { tokens, calls, fetchRpc, setDown: (d: boolean) => { down = d; } };
}

describe("an ERC-8004 link", () => {
  const did = didKeyOf(generateKeyPair().publicKey);
  const chain = standInChain();
  const files = new Map<string, string>();
  const fetched: string[] = [];
  const resolver = createErc8004Resolver({
    rpc: { [CHAIN]: RPC }, registries: [AGENT_REGISTRY],
    ipfsGateway: "https://ipfs.example.test",
    fetch: chain.fetchRpc,
    fetchFile: async (url, o) => {
      fetched.push(url);
      const f = files.get(url);
      if (f === undefined) throw new Error(`${url} answered 404`);
      if (f.length > o.maxBytes) throw new Error(`${url} is larger than ${o.maxBytes} bytes`);
      return Buffer.from(f);
    },
  });
  const check = (agentId: string, key = did) => resolver.check({ agentRegistry: AGENT_REGISTRY, agentId }, key);

  it("holds when the file lists the token and the agent's key, over https, inline, or through the IPFS gateway", async () => {
    chain.tokens.set("7", "https://carted.example/agent.json");
    files.set("https://carted.example/agent.json", registration({ did }));
    const r = await check("7");
    expect(r).toMatchObject({ ok: true, link: { agentRegistry: AGENT_REGISTRY, agentId: "7", owner: OWNER, block: 0x1a2b3c, fileDigest: expect.stringMatching(/^[0-9a-f]{64}$/) } });

    chain.tokens.set("8", `data:application/json;base64,${Buffer.from(registration({ did, agentId: "8" })).toString("base64")}`);
    expect((await check("8")).ok).toBe(true);

    chain.tokens.set("9", "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/agent.json");
    files.set("https://ipfs.example.test/ipfs/bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/agent.json", registration({ did, agentId: "9" }));
    expect((await check("9")).ok).toBe(true);
  });

  it("is refused, with the reason, when the chain or the file does not agree", async () => {
    const cases: [string, string, string][] = [
      ["404", "", "does not exist"],
      ["20", registration({ did, agentId: "20", active: false }), "not active"],
      ["21", registration({ did, agentId: "99" }), "does not list token 21"],
      ["22", registration({ did, agentId: "22", registry: `eip155:1:${REGISTRY_ADDRESS}` }), "does not list token 22"],
      ["23", registration({ did: didKeyOf(generateKeyPair().publicKey), agentId: "23" }), "no DID service with the agent's key"],
      ["24", registration({ did, agentId: "24", type: "https://example.test/other" }), "not an ERC-8004 registration-v1 file"],
      ["25", "{ not json", "not JSON"],
      ["26", "x".repeat(70 * 1024), "larger than"],
    ];
    for (const [id, file, error] of cases) {
      if (id !== "404") {
        chain.tokens.set(id, `https://carted.example/${id}.json`);
        files.set(`https://carted.example/${id}.json`, file);
      }
      const r = await check(id);
      expect(r.ok, id).toBe(false);
      expect(!r.ok && r.error, id).toContain(error);
    }
    chain.tokens.set("30", "ipfs://bafy/agent.json");
    expect(await createErc8004Resolver({ rpc: { [CHAIN]: RPC }, registries: [AGENT_REGISTRY], fetch: chain.fetchRpc }).check({ agentRegistry: AGENT_REGISTRY, agentId: "30" }, did)).toMatchObject({ ok: false, error: expect.stringContaining("no IPFS gateway") });
    chain.tokens.set("31", "http://carted.example/agent.json");
    expect(await check("31")).toMatchObject({ ok: false, error: expect.stringContaining("not https, ipfs, or an inline JSON data URI") });
    expect(await resolver.check({ agentRegistry: `eip155:1:${REGISTRY_ADDRESS}`, agentId: "7" }, did)).toMatchObject({ ok: false, error: expect.stringContaining("not an Identity Registry that this registry trusts") });
    chain.setDown(true);
    expect(await check("7")).toMatchObject({ ok: false, error: expect.stringContaining("could not be reached") });
    chain.setDown(false);
  });

  it("refuses a link to a contract that the operator does not trust, on that chain, before it asks the chain", async () => {
    // token 7 of the stand-in contract holds a file that lists the agent's key, so only the trust list refuses it
    chain.tokens.set("7", "https://carted.example/agent.json");
    files.set("https://carted.example/agent.json", registration({ did }));
    const other = `eip155:${CHAIN}:0x00000000000000000000000000000000000000c0`;
    const logged: string[] = [];
    const trusting = (registries?: string[]) => createErc8004Resolver({ rpc: { [CHAIN]: RPC, "1": RPC }, ...(registries ? { registries } : {}), fetch: chain.fetchRpc, fetchFile: async () => Buffer.from(registration({ did })), log: (m) => logged.push(m) });
    const before = chain.calls.length;
    for (const [registries, agentRegistry] of [[undefined, AGENT_REGISTRY], [[other], AGENT_REGISTRY], [[AGENT_REGISTRY], `eip155:1:${REGISTRY_ADDRESS}`]] as const) {
      const r = await trusting(registries && [...registries]).check({ agentRegistry, agentId: "7" }, did);
      expect(r, `${registries} ${agentRegistry}`).toMatchObject({ ok: false, error: expect.stringContaining(`${agentRegistry} is not an Identity Registry that this registry trusts`) });
    }
    expect(chain.calls.length).toBe(before);
    // the trust list names the chains the registry links on
    const trusted = trusting([AGENT_REGISTRY]);
    expect(trusted.chains).toEqual([CHAIN]);
    expect((await trusted.check({ agentRegistry: AGENT_REGISTRY, agentId: "7" }, did)).ok).toBe(true);
    // a chain with an RPC URL and no trusted contract is named once at start, so the operator sees why it links nothing
    expect(logged.filter((m) => m.includes("chain 1 has an RPC URL and no trusted Identity Registry")).length).toBeGreaterThan(0);
    expect(() => createErc8004Resolver({ rpc: { [CHAIN]: RPC }, registries: [`eip155:1:${REGISTRY_ADDRESS}`] })).toThrow("on chain 1, which has no RPC URL");
    expect(() => createErc8004Resolver({ rpc: { [CHAIN]: RPC }, registries: [REGISTRY_ADDRESS] })).toThrow("is not eip155:<chain id>:<registry address>");
  });

  it("refuses at start an RPC URL with a user name or password, and does not repeat it", () => {
    // fetch refuses such a URL with an error that names it whole, and the check's error reaches the tenant: the
    // provider's secret would go to every tenant that links a token
    for (const url of ["https://:PROJECT_SECRET@rpc.example.test/v3/p", "https://user:PROJECT_SECRET@rpc.example.test/", "https://PROJECT_SECRET@rpc.example.test/"]) {
      let message = "";
      try {
        createErc8004Resolver({ rpc: { [CHAIN]: url } });
      } catch (e) {
        message = (e as Error).message;
      }
      expect(message, url).toContain("carries a user name or password");
      expect(message, url).not.toContain("PROJECT_SECRET");
    }
  });

  it("tells the tenant only that the RPC could not be reached, and logs the detail with the URL cut to its origin", async () => {
    // a provider's key is often the URL's path; the detail of a failed fetch may name the URL
    const keyed = "https://rpc.example.test/v3/PATH_SECRET";
    const logged: string[] = [];
    const failing = createErc8004Resolver({ rpc: { [CHAIN]: keyed }, registries: [AGENT_REGISTRY], log: (m) => logged.push(m), fetch: async (u) => { throw new TypeError(`fetch failed for ${String(u)}`, { cause: new Error("connect ECONNREFUSED 192.0.2.1:443") }); } });
    expect(await failing.check({ agentRegistry: AGENT_REGISTRY, agentId: "7" }, did)).toEqual({ ok: false, error: "the chain's RPC could not be reached" });
    expect(logged).toHaveLength(1);
    expect(logged[0]).toContain("https://rpc.example.test");
    expect(logged[0]).toContain("ECONNREFUSED");
    expect(logged[0]).not.toContain("PATH_SECRET");
  });

  it("follows no redirect of the RPC and reads its answer only up to a size cap", async () => {
    const inits: RequestInit[] = [];
    const watched = createErc8004Resolver({ rpc: { [CHAIN]: RPC }, registries: [AGENT_REGISTRY], fetch: (url, init) => { inits.push(init ?? {}); return chain.fetchRpc(url, init); } });
    chain.tokens.set("31", `data:application/json;base64,${Buffer.from(registration({ did, agentId: "31" })).toString("base64")}`);
    expect((await watched.check({ agentRegistry: AGENT_REGISTRY, agentId: "31" }, did)).ok).toBe(true);
    expect(inits).toHaveLength(3);
    expect(inits.every((i) => i.redirect === "manual")).toBe(true);
    let cancelled = 0;
    const unread = (status: number) => createErc8004Resolver({ rpc: { [CHAIN]: RPC }, registries: [AGENT_REGISTRY], fetch: async () => new Response(new ReadableStream({ cancel() { cancelled += 1; } }), { status, headers: { location: "http://169.254.169.254/" } }) });
    expect(await unread(307).check({ agentRegistry: AGENT_REGISTRY, agentId: "7" }, did)).toEqual({ ok: false, error: "the chain's RPC answered a redirect (307), which the registry does not follow" });
    expect(await unread(500).check({ agentRegistry: AGENT_REGISTRY, agentId: "7" }, did)).toEqual({ ok: false, error: "the chain's RPC answered 500" });
    // the body of an answer that the registry does not read is let go, so the connection is free
    expect(cancelled).toBe(2);
    // an answer far larger than any token URI the registry reads is not read to its end
    let pulled = 0;
    const endless = () => new Response(new ReadableStream<Uint8Array>({ pull(c) { pulled += 1; if (pulled > 10_000) return c.close(); c.enqueue(new Uint8Array(64 * 1024).fill(0x20)); } }), { status: 200, headers: { "content-type": "application/json" } });
    const flooded = createErc8004Resolver({ rpc: { [CHAIN]: RPC }, registries: [AGENT_REGISTRY], fetch: async () => endless() });
    expect(await flooded.check({ agentRegistry: AGENT_REGISTRY, agentId: "7" }, did)).toMatchObject({ ok: false, error: expect.stringContaining("larger than") });
    expect(pulled).toBeLessThan(100);
  });

  it("never lets an IPFS path climb out of the gateway's /ipfs/ path", async () => {
    for (const [id, uri] of [
      ["32", "ipfs://bafy/../../.well-known/x"],
      ["33", "ipfs://bafy/./agent.json"],
      ["34", "ipfs://bafy/a/../../../admin"],
      ["35", "ipfs://bafy/%2e%2e/%2e%2e/x"],
      ["36", "ipfs://../x"],
    ] as const) {
      chain.tokens.set(id, uri);
      const before = fetched.length;
      const r = await check(id);
      expect(r.ok, uri).toBe(false);
      expect(!r.ok && r.error, uri).toContain("the IPFS URI is not a CID and a path of plain segments");
      expect(fetched.length, uri).toBe(before);
    }
    // a gateway with a path of its own keeps the path under its own /ipfs/
    const prefixed = createErc8004Resolver({ rpc: { [CHAIN]: RPC }, registries: [AGENT_REGISTRY], fetch: chain.fetchRpc, ipfsGateway: "https://gw.example.test/base", fetchFile: async (url) => { fetched.push(url); return Buffer.from(registration({ did, agentId: "37" })); } });
    chain.tokens.set("37", "ipfs://bafyok/agent.json");
    expect((await prefixed.check({ agentRegistry: AGENT_REGISTRY, agentId: "37" }, did)).ok).toBe(true);
    expect(fetched.at(-1)).toBe("https://gw.example.test/base/ipfs/bafyok/agent.json");
  });

  it("never fetches a registration file from an internal address", async () => {
    const plain = createErc8004Resolver({ rpc: { [CHAIN]: RPC }, registries: [AGENT_REGISTRY], fetch: chain.fetchRpc, timeoutMs: 2000 });
    for (const [id, uri] of [["40", "https://127.0.0.1/agent.json"], ["41", "https://[::1]/agent.json"], ["42", "https://169.254.169.254/latest/meta-data"], ["43", "https://localhost/agent.json"]] as const) {
      chain.tokens.set(id, uri);
      const r = await plain.check({ agentRegistry: AGENT_REGISTRY, agentId: id }, did);
      expect(r.ok, uri).toBe(false);
      expect(!r.ok && r.error, uri).toMatch(/internal address/);
    }
  });

  it("ends a registration file fetch at its deadline, even when the host keeps the connection alive", async () => {
    // a host that sends a byte now and then never trips a socket idle timeout; the fetch must still end at the deadline
    let given: AbortSignal | undefined;
    const slow = createErc8004Resolver({ rpc: { [CHAIN]: RPC }, registries: [AGENT_REGISTRY], fetch: chain.fetchRpc, timeoutMs: 200, fetchFile: (_url, o) => { given = o.signal; return new Promise<Buffer>(() => {}); } });
    chain.tokens.set("44", "https://slow.example/agent.json");
    const started = Date.now();
    const r = await slow.check({ agentRegistry: AGENT_REGISTRY, agentId: "44" }, did);
    expect(r).toMatchObject({ ok: false, error: expect.stringContaining("did not finish within 200 ms") });
    expect(Date.now() - started).toBeLessThan(5000);
    expect(given?.aborted).toBe(true);
  });

  it("takes a token id only when it is a uint256", () => {
    const max = (2n ** 256n - 1n).toString();
    expect(Erc8004LinkSchema.safeParse({ agentRegistry: AGENT_REGISTRY, agentId: max }).success).toBe(true);
    const over = Erc8004LinkSchema.safeParse({ agentRegistry: AGENT_REGISTRY, agentId: (2n ** 256n).toString() });
    expect(over.success).toBe(false);
    expect(over.error?.issues[0]?.message).toBe("agentId is not a uint256");
    expect(Erc8004LinkSchema.safeParse({ agentRegistry: AGENT_REGISTRY, agentId: "9".repeat(78) }).success).toBe(false);
    // not decimal: refused with the reason, never thrown out of safeParse (which would make the portal answer 500)
    for (const agentId of ["abc", "1e3", "7.5"]) {
      const r = Erc8004LinkSchema.safeParse({ agentRegistry: AGENT_REGISTRY, agentId });
      expect(r.success, agentId).toBe(false);
      expect(r.error?.issues.map((i) => i.message), agentId).toContain("agentId is the token id in decimal");
    }
  });

  it("reads an ABI string only when its encoding holds together", () => {
    expect(decodeAbiString(abiString("ipfs://x"), 100)).toBe("ipfs://x");
    expect(() => decodeAbiString(abiString("ipfs://x").slice(0, 140), 100)).toThrow("shorter than the string");
    expect(() => decodeAbiString(abiString("x".repeat(200)), 100)).toThrow("longer than 100 bytes");
    expect(() => decodeAbiString("0x1234", 100)).toThrow("not an ABI-encoded string");
  });
});

describe("the registry with ERC-8004 links", () => {
  let db: PGlite;
  let tenancy: PostgresTenancy;
  let portal: RunningPortal;
  let bare: RunningPortal;
  const registryKey = generateKeyPair();
  const chain = standInChain();
  const files = new Map<string, string>();
  const resolver: Erc8004Resolver = createErc8004Resolver({ rpc: { [CHAIN]: RPC }, registries: [AGENT_REGISTRY], fetch: chain.fetchRpc, fetchFile: async (url) => { const f = files.get(url); if (f === undefined) throw new Error("404"); return Buffer.from(f); } });
  let n = 0;
  const owner = async (base: string, tenant: string) => {
    let cookie = "";
    const from = `10.8.0.${++n}`;
    const call = async (method: string, path: string, body?: unknown) => {
      const res = await fetch(new URL(path, base), { method, headers: { "x-forwarded-for": from, ...(cookie ? { cookie } : {}), ...(body !== undefined ? { "content-type": "application/json" } : {}) }, body: body !== undefined ? JSON.stringify(body) : undefined });
      const set = res.headers.get("set-cookie");
      if (set) cookie = set.split(";")[0]!;
      return { status: res.status, json: (await res.json().catch(() => ({}))) as any };
    };
    expect((await call("POST", "/api/register", { email: `${tenant}@example.com`, password: "a-long-enough-password", tenant, name: "Ana", company: tenant })).status).toBe(200);
    return call;
  };
  const inDays = (d: number) => new Date(Date.now() + d * 86_400_000).toISOString();
  /** the key's did:key and its proof for registering it with `tenant` */
  const keyed = (tenant: string, key: KeyPair) => registrationProof(key, "https://app.example.test/", tenant);
  const publish = (id: string, did: string, o: { active?: boolean } = {}) => {
    chain.tokens.set(id, `https://agents.example/${id}.json`);
    files.set(`https://agents.example/${id}.json`, registration({ did, agentId: id, ...o }));
  };
  /** a check that tells when it starts, and waits until `open` before it asks the chain */
  const held = () => {
    let open!: () => void;
    let reached!: () => void;
    const started = new Promise<void>((r) => (reached = r));
    const gate = new Promise<void>((r) => (open = r));
    const check = async (link: { agentRegistry: string; agentId: string }, key: string) => { reached(); await gate; return resolver.check(link, key); };
    return { check, started, open };
  };

  beforeAll(async () => {
    db = new PGlite();
    await db.query("SELECT 1");
    tenancy = new PostgresTenancy(db);
    portal = await servePortal({ tenancy, client: db, secret: "portal-secret-for-erc8004-tests-32-chars", publicUrl: "https://log.example.test/", portalUrl: "https://app.example.test/", registry: { signer: localSigner(registryKey), erc8004: resolver, erc8004RecheckSeconds: 3600 }, trustProxy: true, log: () => {} }, { port: 0 });
    bare = await servePortal({ tenancy, client: db, secret: "portal-secret-for-erc8004-tests-32-chars", publicUrl: "https://log.example.test/", portalUrl: "https://app.example.test/", registry: { signer: localSigner(registryKey) }, trustProxy: true, log: () => {}, prefix: "bare_" }, { port: 0 });
  }, 60_000);
  afterAll(async () => {
    await portal?.close();
    await bare?.close();
    await db?.close();
  });

  it("links an agent whose registration file lists its key, and every passport carries the link to the door", async () => {
    const doc = await (await fetch(new URL(REGISTRY_DOCUMENT_PATH, portal.url))).json() as { erc8004Chains: string[] };
    expect(doc.erc8004Chains).toEqual([CHAIN]);
    const call = await owner(portal.url, "carted");
    const agent = generateKeyPair();
    const did = didKeyOf(agent.publicKey);
    publish("7", did);
    const r = await call("POST", "/api/agents", { name: "Carted shopper", contact: "agents@carted.example", capabilities: ["refunds"], ...keyed("carted", agent), expiresAt: inDays(30), erc8004: { agentRegistry: AGENT_REGISTRY.toUpperCase().replace("EIP155", "eip155").replace("0X", "0x"), agentId: "7" } });
    expect(r.status).toBe(200);
    expect(r.json.agent.erc8004).toMatchObject({ agentRegistry: AGENT_REGISTRY, agentId: "7", owner: OWNER, block: 0x1a2b3c });
    const v = verifyPassport(r.json.passport, [registryKey], new Date().toISOString());
    expect(v.ok && v.passport.erc8004).toEqual({ agentRegistry: AGENT_REGISTRY, agentId: "7", owner: OWNER, block: 0x1a2b3c });

    // the door reads the link from the passport, and asks the chain nothing
    const req = { method: "POST", url: "/refunds", headers: { host: "shop.example", [PASSPORT_HEADER]: passportHeader(r.json.passport) }, socket: { remoteAddress: "203.0.113.9" } } as unknown as DoorRequest;
    const a = classifyArrival(req, [], "refund", false, new Date().toISOString(), { outcome: "verified", agent: did, keyid: did, label: "sig1", nonce: true, covered: ["@authority", "@method", "@path", "@query", PASSPORT_HEADER, "content-digest"] }, undefined, [registryKey], true).arrival;
    expect(a).toMatchObject({ class: "verified", passport: { outcome: "verified", erc8004: { agentRegistry: AGENT_REGISTRY, agentId: "7", owner: OWNER } } });

    // someone verified as themselves, by their own grant, attaching this agent's public passport: the link stays out
    const principal = generateKeyPair();
    const thief = generateKeyPair();
    const thiefDid = didKeyOf(thief.publicKey);
    const grant = createDelegation(principal, { version: "0.1", principal: "shop-owner", agent: thiefDid, scopes: ["refund"], issuedAt: new Date(Date.now() - 1000).toISOString(), expiresAt: inDays(1) });
    const carried = { method: "POST", url: "/refunds", headers: { host: "shop.example", authorization: `Bearer ${grantHeader(grant)}`, [PASSPORT_HEADER]: passportHeader(r.json.passport) }, socket: { remoteAddress: "203.0.113.9" } } as unknown as DoorRequest;
    const t = classifyArrival(carried, [principal], "refund", false, new Date().toISOString(), { outcome: "verified", agent: thiefDid, keyid: thiefDid, label: "sig1", nonce: true, covered: ["@authority", "@method", "@path", "@query", PASSPORT_HEADER, "content-digest"] }, undefined, [registryKey], true).arrival;
    expect(t).toMatchObject({ class: "verified", subject: thiefDid, passport: { outcome: "wrong-sender" } });
    expect(t.passport!.erc8004).toBeUndefined();
  });

  it("will not start with a recheck interval that would keep every link out of every passport", () => {
    const start = (erc8004RecheckSeconds: number) => () => portalHandler({ tenancy: new PostgresTenancy(db), client: db, secret: "portal-secret-for-erc8004-tests-32-chars", publicUrl: "https://log.example.test/", portalUrl: "https://app.example.test/", registry: { signer: localSigner(registryKey), erc8004: resolver, erc8004RecheckSeconds }, log: () => {} });
    for (const bad of [Number.NaN, 0, -1, 59, 1.5, 86_401]) expect(start(bad), String(bad)).toThrow("rechecked every 60 to 86400 seconds");
    expect(start(60)).not.toThrow();
  });

  it("will not start with a resolver that names no trusted contracts", () => {
    // a resolver made by other code may lack the list; without it no link could be judged, so the portal stops at start
    const { registries: _registries, ...unlisted } = resolver;
    expect(() => portalHandler({ tenancy: new PostgresTenancy(db), client: db, secret: "portal-secret-for-erc8004-tests-32-chars", publicUrl: "https://log.example.test/", portalUrl: "https://app.example.test/", registry: { signer: localSigner(registryKey), erc8004: unlisted as unknown as Erc8004Resolver }, log: () => {} })).toThrow("names no trusted Identity Registry contracts");
  });

  it("refuses a link the chain does not back, and a link on a registry that reads no chain", async () => {
    const call = await owner(portal.url, "bravo");
    const bravo = keyed("bravo", generateKeyPair());
    publish("50", didKeyOf(generateKeyPair().publicKey));
    const r = await call("POST", "/api/agents", { name: "Bravo bot", contact: "ops@bravo.example", ...bravo, expiresAt: inDays(30), erc8004: { agentRegistry: AGENT_REGISTRY, agentId: "50" } });
    expect(r.status).toBe(400);
    expect(r.json.error).toContain("erc8004: the registration file lists no DID service with the agent's key");
    expect((await call("POST", "/api/agents", { name: "Bravo bot", contact: "ops@bravo.example", ...bravo, expiresAt: inDays(30), erc8004: { agentRegistry: "eip155:8453:not-an-address", agentId: "50" } })).json.error).toContain("agentRegistry");
    const notDecimal = await call("POST", "/api/agents", { name: "Bravo bot", contact: "ops@bravo.example", ...bravo, expiresAt: inDays(30), erc8004: { agentRegistry: AGENT_REGISTRY, agentId: "abc" } });
    expect(notDecimal.status).toBe(400);
    expect(notDecimal.json.error).toContain("agentId is the token id in decimal");
    const other = await owner(bare.url, "charlie");
    const nolink = await other("POST", "/api/agents", { name: "Charlie", contact: "c@charlie.example", ...keyed("charlie", generateKeyPair()), expiresAt: inDays(30), erc8004: { agentRegistry: AGENT_REGISTRY, agentId: "7" } });
    expect(nolink).toEqual({ status: 400, json: { error: "erc8004: this registry reads no ERC-8004 registry" } });
  });

  it("checks a standing link again when the key rotates, and unlinks on null", async () => {
    const call = await owner(portal.url, "delta");
    const firstKey = generateKeyPair();
    const secondKey = generateKeyPair();
    const first = didKeyOf(firstKey.publicKey);
    const second = didKeyOf(secondKey.publicKey);
    publish("60", first);
    const r = await call("POST", "/api/agents", { name: "Delta", contact: "d@delta.example", ...keyed("delta", firstKey), expiresAt: inDays(30), erc8004: { agentRegistry: AGENT_REGISTRY, agentId: "60" } });
    const id = r.json.agent.id;
    // the file still names the old key: the rotation is refused, and nothing changes
    const refused = await call("POST", `/api/agents/${id}`, keyed("delta", secondKey));
    expect(refused.status).toBe(400);
    expect(refused.json.error).toContain("no DID service with the agent's key");
    publish("60", second);
    const rotated = await call("POST", `/api/agents/${id}`, keyed("delta", secondKey));
    expect(rotated.json.agent).toMatchObject({ agent: second, erc8004: { agentId: "60" } });
    const unlinked = await call("POST", `/api/agents/${id}`, { erc8004: null });
    expect(unlinked.json.agent.erc8004).toBeNull();
    const v = verifyPassport(unlinked.json.passport, [registryKey], new Date().toISOString());
    expect(v.ok && v.passport.erc8004).toBeUndefined();
  });

  it("stores a late recheck only while the row still names the key and the token that were checked", async () => {
    const store = new RegistryStore(db, "https://app.example.test/", "cas_");
    const checker = (link: { agentRegistry: string; agentId: string }, key: string) => resolver.check(link, key);
    const key = generateKeyPair();
    const did = didKeyOf(key.publicKey);
    publish("80", did);
    publish("81", did);
    const e = await store.register("foxtrot", { name: "Fox", contact: "f@fox.example", ...registrationProof(key, "https://app.example.test/", "foxtrot"), expiresAt: inDays(30), erc8004: { agentRegistry: AGENT_REGISTRY, agentId: "80" } }, Date.now(), checker);
    // a recheck of token 80 starts; while it is in flight the owner moves the link to token 81
    const checked = { agent: did, link: { agentRegistry: AGENT_REGISTRY, agentId: "80" } };
    const late = await resolver.check(checked.link, did);
    expect(late.ok).toBe(true);
    await store.update("foxtrot", e.id, { erc8004: { agentRegistry: AGENT_REGISTRY, agentId: "81" } }, Date.now(), checker);
    // the late success does not bring token 80 back, and a late failure does not mark token 81 broken
    expect((await store.recordErc8004(e.id, checked, late))!.erc8004).toMatchObject({ agentId: "81" });
    expect((await store.recordErc8004(e.id, checked, { ok: false, error: "the registration file says the agent is not active" }))!.erc8004!.error).toBeUndefined();
    // the same after a key rotation: a result checked for the old key is not stored
    const next = generateKeyPair();
    publish("81", didKeyOf(next.publicKey));
    await store.update("foxtrot", e.id, registrationProof(next, "https://app.example.test/", "foxtrot"), Date.now(), checker);
    const oldKey = { agent: did, link: { agentRegistry: AGENT_REGISTRY, agentId: "81" } };
    expect((await store.recordErc8004(e.id, oldKey, { ok: false, error: "no DID service" }))!.erc8004!.error).toBeUndefined();
    // a result for what the row names now is stored
    const now = { agent: didKeyOf(next.publicKey), link: { agentRegistry: AGENT_REGISTRY, agentId: "81" } };
    expect((await store.recordErc8004(e.id, now, { ok: false, error: "the registration file says the agent is not active" }))!.erc8004!.error).toContain("not active");
    // two portal instances check the same link: a slow success that started first does not replace a later failure
    const t1 = Date.now() + 1000;
    const slow = await resolver.check(now.link, now.agent, new Date(t1));
    expect(slow.ok).toBe(true);
    await store.recordErc8004(e.id, now, { ok: false, error: "the registration file lists no DID service" }, t1 + 1000);
    expect((await store.recordErc8004(e.id, now, slow, t1))!.erc8004!.error).toContain("no DID service");
    // a check that started after the failure is stored
    expect((await store.recordErc8004(e.id, now, await resolver.check(now.link, now.agent, new Date(t1 + 2000)), t1 + 2000))!.erc8004!.error).toBeUndefined();
  });

  it("writes no change that read the entry before another change was written, so a removed capability or link does not come back", async () => {
    const store = new RegistryStore(db, "https://app.example.test/", "stale_");
    const plain = (link: { agentRegistry: string; agentId: string }, k: string) => resolver.check(link, k);
    const key = generateKeyPair();
    const next = generateKeyPair();
    publish("100", didKeyOf(key.publicKey));
    publish("101", didKeyOf(key.publicKey));
    const e = await store.register("golf", { name: "Golf", contact: "g@golf.example", capabilities: ["orders", "refunds"], ...registrationProof(key, "https://app.example.test/", "golf"), expiresAt: inDays(30), erc8004: { agentRegistry: AGENT_REGISTRY, agentId: "100" } }, Date.now(), plain);

    // a change of link reads the entry and waits on the chain; meanwhile another change removes a capability
    const relink = held();
    const late = store.update("golf", e.id, { erc8004: { agentRegistry: AGENT_REGISTRY, agentId: "101" } }, Date.now(), relink.check);
    await relink.started;
    expect(await store.update("golf", e.id, { capabilities: ["orders"] }, Date.now(), plain)).toMatchObject({ capabilities: ["orders"] });
    relink.open();
    await expect(late).rejects.toThrow(RegistryConflict);
    await expect(late).rejects.toThrow("read the entry again and retry");
    expect(await store.get(e.id)).toMatchObject({ capabilities: ["orders"], erc8004: { agentId: "100" } });

    // a key rotation checks the standing link again for the new key; meanwhile another change removes the link
    publish("100", didKeyOf(next.publicKey));
    const rotate = held();
    const rotated = store.update("golf", e.id, registrationProof(next, "https://app.example.test/", "golf"), Date.now(), rotate.check);
    await rotate.started;
    expect((await store.update("golf", e.id, { erc8004: null }, Date.now(), plain))!.erc8004).toBeNull();
    rotate.open();
    await expect(rotated).rejects.toThrow(RegistryConflict);
    expect(await store.get(e.id)).toMatchObject({ agent: didKeyOf(key.publicKey), erc8004: null, capabilities: ["orders"] });
  });

  it("writes no row and issues no passport for a tenant disabled while a link is checked", async () => {
    // the check waits on the chain; a disable that lands during that wait still stops the write and the passport
    let next: ReturnType<typeof held> | null = null;
    const gated: Erc8004Resolver = { ...resolver, check: (link, key) => { const h = next; next = null; return h ? h.check(link, key) : resolver.check(link, key); } };
    const duringCheck = async <T>(start: () => Promise<T>): Promise<T> => {
      const h = (next = held());
      const result = start();
      await h.started;
      await tenancy.disableTenant("hotel", "operator");
      h.open();
      return result;
    };
    const g = await servePortal({ tenancy, client: db, secret: "portal-secret-for-erc8004-tests-32-chars", publicUrl: "https://log.example.test/", portalUrl: "https://app.example.test/", registry: { signer: localSigner(registryKey), erc8004: gated }, trustProxy: true, log: () => {}, prefix: "gate_" }, { port: 0 });
    try {
      const call = await owner(g.url, "hotel");
      const first = generateKeyPair();
      const second = generateKeyPair();
      publish("110", didKeyOf(first.publicKey));
      publish("111", didKeyOf(second.publicKey));
      const body = (k: KeyPair, agentId: string) => ({ name: "Hotel bot", contact: "h@hotel.example", ...keyed("hotel", k), expiresAt: inDays(30), erc8004: { agentRegistry: AGENT_REGISTRY, agentId } });
      const r = await call("POST", "/api/agents", body(first, "110"));
      expect(r.status).toBe(200);
      const id = r.json.agent.id as string;
      const refused = { status: 403, json: { error: "this tenant is disabled; its agents cannot be registered, changed, or revoked" } };

      expect(await duringCheck(() => call("POST", "/api/agents", body(second, "111")))).toEqual(refused);
      await tenancy.enableTenant("hotel", "operator");
      expect(await duringCheck(() => call("POST", `/api/agents/${id}`, { name: "Renamed", erc8004: { agentRegistry: AGENT_REGISTRY, agentId: "110" } }))).toEqual(refused);
      await tenancy.enableTenant("hotel", "operator");
      expect((await call("GET", "/api/agents")).json.agents.map((a: { name: string }) => a.name)).toEqual(["Hotel bot"]);

      // a stale link is checked again before a passport carries it, and the tenant is disabled during that check
      await db.query(`UPDATE gate_agents SET erc8004 = jsonb_set(erc8004::jsonb, '{checkedAt}', to_jsonb($2::text))::text WHERE id = $1`, [id, new Date(Date.now() - 7200_000).toISOString()]);
      const passport = await duringCheck(() => fetch(new URL(`/registry/agents/${id}/passport`, g.url)).then(async (res) => ({ status: res.status, json: await res.json() })));
      expect(passport).toEqual({ status: 410, json: { error: "the agent's owner is disabled; the registry issues it no passport", status: "disabled" } });
    } finally {
      await g.close();
    }
  });

  it("keeps a link to a contract that the operator does not trust out of every passport, however fresh its check", async () => {
    const call = await owner(portal.url, "india");
    const r = await call("POST", "/api/agents", { name: "India bot", contact: "i@india.example", ...keyed("india", generateKeyPair()), expiresAt: inDays(30) });
    // a link stored before the operator's trust list left its contract out
    const untrusted = { agentRegistry: `eip155:${CHAIN}:0x00000000000000000000000000000000000000c0`, agentId: "7", owner: OWNER, block: 1, fileDigest: "d".repeat(64), checkedAt: new Date().toISOString() };
    await db.query("UPDATE portal_agents SET erc8004 = $2 WHERE id = $1", [r.json.agent.id, JSON.stringify(untrusted)]);
    const v = verifyPassport(await (await fetch(new URL(`/registry/agents/${r.json.agent.id}/passport`, portal.url))).json(), [registryKey], new Date().toISOString());
    expect(v.ok).toBe(true);
    expect(v.ok && v.passport.erc8004).toBeUndefined();
    // its entry, public and for the owner, shows that the registry does not trust the contract
    const entry = (await (await fetch(new URL(`/registry/agents/${r.json.agent.id}`, portal.url))).json()) as { erc8004: { error?: string } };
    expect(entry.erc8004.error).toBe(UNTRUSTED_ERC8004);
    expect((await call("GET", "/api/agents")).json.agents[0].erc8004.error).toBe(UNTRUSTED_ERC8004);
  });

  it("answers a write that committed before a disable with its entry and no passport", async () => {
    // the passport is signed after the write commits; a disable that lands while it is signed stops the passport only
    const base = localSigner(registryKey);
    let hold: Promise<void> | null = null;
    let signing: () => void = () => {};
    const slow = { keyid: base.keyid, keys: () => base.keys(), sign: async (type: string, payload: unknown) => { const h = hold; hold = null; if (h) { signing(); await h; } return base.sign(type, payload); } };
    const duringSign = async <T>(start: () => Promise<T>): Promise<T> => {
      let open!: () => void;
      const started = new Promise<void>((r) => (signing = r));
      hold = new Promise<void>((r) => (open = r));
      const result = start();
      await started;
      await tenancy.disableTenant("juliet", "operator");
      open();
      const out = await result;
      await tenancy.enableTenant("juliet", "operator");
      return out;
    };
    const g = await servePortal({ tenancy, client: db, secret: "portal-secret-for-erc8004-tests-32-chars", publicUrl: "https://log.example.test/", portalUrl: "https://app.example.test/", registry: { signer: slow, erc8004: resolver }, trustProxy: true, log: () => {}, prefix: "signed_" }, { port: 0 });
    try {
      const call = await owner(g.url, "juliet");
      const registered = await duringSign(() => call("POST", "/api/agents", { name: "Juliet bot", contact: "j@juliet.example", ...keyed("juliet", generateKeyPair()), expiresAt: inDays(30) }));
      expect(registered.status).toBe(200);
      expect(registered.json.agent).toMatchObject({ name: "Juliet bot", status: "active" });
      expect(registered.json.passport).toBeUndefined();
      const changed = await duringSign(() => call("POST", `/api/agents/${registered.json.agent.id}`, { name: "Juliet two" }));
      expect(changed.status).toBe(200);
      expect(changed.json.agent.name).toBe("Juliet two");
      expect(changed.json.passport).toBeUndefined();
      expect((await call("GET", "/api/agents")).json.agents.map((a: { name: string }) => a.name)).toEqual(["Juliet two"]);
    } finally {
      await g.close();
    }
  });

  it("checks a stale link again before a passport carries it, drops it when the file stops agreeing, and does not ask the chain on every request", async () => {
    const call = await owner(portal.url, "echo");
    const echoKey = generateKeyPair();
    const did = didKeyOf(echoKey.publicKey);
    publish("70", did);
    const r = await call("POST", "/api/agents", { name: "Echo", contact: "e@echo.example", ...keyed("echo", echoKey), expiresAt: inDays(30), erc8004: { agentRegistry: AGENT_REGISTRY, agentId: "70" } });
    const id = r.json.agent.id;
    // the last check is two hours old, and since then the owner marked the agent inactive
    await db.query(`UPDATE portal_agents SET erc8004 = jsonb_set(erc8004::jsonb, '{checkedAt}', to_jsonb($2::text))::text WHERE id = $1`, [id, new Date(Date.now() - 7200_000).toISOString()]);
    publish("70", did, { active: false });
    const before = chain.calls.length;
    const passport = await (await fetch(new URL(`/registry/agents/${id}/passport`, portal.url))).json();
    expect(chain.calls.length).toBeGreaterThan(before);
    const v = verifyPassport(passport, [registryKey], new Date().toISOString());
    expect(v.ok && v.passport.erc8004).toBeUndefined();
    const entry = await (await fetch(new URL(`/registry/agents/${id}`, portal.url))).json() as { erc8004: { error: string } };
    expect(entry.erc8004.error).toContain("not active");
    // a second request within the minute does not reach the chain
    const after = chain.calls.length;
    await fetch(new URL(`/registry/agents/${id}/passport`, portal.url));
    expect(chain.calls.length).toBe(after);
  });
});
