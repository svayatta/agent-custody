// A config key the schema did not know was dropped without a word, and the setting it was meant for kept its default:
// a log configured with "hashonly" received whole receipts, and a gateway configured with "stict" ran without strict
// mode. Every object in every config is strict now, and a loader stops with the path of the key and the known key it
// nearly is. Each test below fails when a schema goes back to dropping keys.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { checkConfig } from "../src/check.ts";
import { AcsGuardianConfigSchema, DoorConfigSchema, EgressConfigSchema, GatewayConfigSchema, SdkConfigSchema, loadAcsGuardianConfig, loadConfig, loadDoorConfig, loadEgressConfig, loadSdkConfig } from "../src/config.ts";
import { buildFixture, buildSdkFixture } from "../scripts/fixture.ts";

const repo = join(import.meta.dirname, "..", "..", "..");
const cli = join(import.meta.dirname, "..", "src", "cli.ts");
const tmp = (name: string) => mkdtempSync(join(tmpdir(), `agent-custody-config-keys-${name}-`));
const read = (file: string) => JSON.parse(readFileSync(file, "utf8")) as Record<string, any>;

/** Writes a copy of `config`, changed by `edit`, to a file of its own. */
function write(config: Record<string, any>, edit: (c: Record<string, any>) => void = () => {}): string {
  const c = structuredClone(config);
  edit(c);
  const file = join(tmp("file"), "config.json");
  writeFileSync(file, JSON.stringify(c));
  return file;
}

/** A remote, hash-only, pinned log in place of the local file: the log strict mode needs. */
const remoteLog = (c: Record<string, any>) => {
  delete c.logFile;
  c.log = { url: "https://log.invalid", hashOnly: true, keys: ["log.pub"] };
};
const misspellHashOnly = (c: Record<string, any>) => {
  remoteLog(c);
  delete c.log.hashOnly;
  c.log.hashonly = true;
};
const thrown = (f: () => unknown): string => {
  try {
    f();
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
  throw new Error("expected the config to be refused");
};

const gatewayExample = () => read(join(repo, "deploy/gateway/example/config/gateway.json"));
const CONFIGS = [
  { kind: "gateway", load: loadConfig, config: gatewayExample },
  { kind: "door", load: loadDoorConfig, config: () => read(join(repo, "deploy/door/proxy/config/door.json")) },
  { kind: "egress witness", load: loadEgressConfig, config: () => read(join(repo, "deploy/gateway/lockdown/config/egress.json")) },
  { kind: "ACS guardian", load: loadAcsGuardianConfig, config: () => read(join(repo, "packages/receipts/examples/acs/acs.json")) },
  { kind: "SDK", load: loadSdkConfig, config: () => read(buildSdkFixture(tmp("sdk")).configFile) },
];

describe("a config key that the schema does not know", () => {
  it.each(CONFIGS)("the repository's own $kind config still loads", ({ load, config }) => {
    expect(() => load(write(config()))).not.toThrow();
  });

  it("the repository's authz door config still loads", () => {
    expect(() => loadDoorConfig(write(read(join(repo, "deploy/door/door.json"))))).not.toThrow();
  });

  it.each(CONFIGS)("$kind: a misspelt log.hashOnly is refused by name, because the log would otherwise receive whole receipts", ({ load, config }) => {
    expect(load(write(config(), remoteLog)).log?.hashOnly).toBe(true);
    expect(() => load(write(config(), misspellHashOnly))).toThrow('log: unknown key "hashonly" (did you mean "hashOnly"?)');
  });

  it("a gateway with a misspelt strict does not load, because it would otherwise run without strict mode", () => {
    expect(loadConfig(write(gatewayExample(), (c) => { remoteLog(c); c.strict = true; })).strict).toBe(true);
    expect(() => loadConfig(write(gatewayExample(), (c) => { remoteLog(c); c.stict = true; }))).toThrow('unknown key "stict" (did you mean "strict"?)');
    // with strict on, a misspelt hashOnly is named, and strict mode's own refusal still stands
    const both = thrown(() => loadConfig(write(gatewayExample(), (c) => { misspellHashOnly(c); c.strict = true; })));
    expect(both).toContain('log: unknown key "hashonly" (did you mean "hashOnly"?)');
    expect(both).toContain("strict mode needs log.hashOnly");
  });

  it("the gateway command stops at start and names the key, where before it served without strict mode", () => {
    const f = buildFixture(tmp("cli"));
    // beside the fixture's own config, so that its relative paths resolve and the gateway of before starts
    const file = join(dirname(f.configFile), "stict.json");
    writeFileSync(file, JSON.stringify({ ...read(f.configFile), stict: true }));
    const r = spawnSync(process.execPath, ["--import", "tsx", cli, "gateway", "--config", file], { encoding: "utf8", timeout: 20_000, input: "" });
    expect(r.status, r.stderr).toBe(1);
    expect(r.stderr).toContain(`${file} is not a valid config: unknown key "stict" (did you mean "strict"?)`);
  });

  it("deep in a config, the path is named, and in a union only the kind of upstream the value fits is told", () => {
    // a misspelt required key: the REST upstream lacks its tools and has a key it does not know
    const rest = thrown(() => loadConfig(write(gatewayExample(), (c) => { c.upstream.rest.toolz = c.upstream.rest.tools; delete c.upstream.rest.tools; })));
    expect(rest).toContain('upstream.rest: unknown key "toolz" (did you mean "tools"?)');
    expect(rest).toContain("upstream.rest.tools: ");
    expect(rest).not.toContain("upstream.command");
    // several upstreams each take a name, and a misspelt one is refused
    const named = (extra: Record<string, unknown>) => write(gatewayExample(), (c) => { c.upstreams = [{ ...c.upstream, name: "shop", ...extra }]; delete c.upstream; });
    expect(loadConfig(named({})).upstreams?.[0]?.name).toBe("shop");
    expect(() => loadConfig(named({ nmae: "x" }))).toThrow('upstreams.0: unknown key "nmae" (did you mean "name"?)');
    // a misspelt capture side would have kept the arguments in clear
    const sdk = read(buildSdkFixture(tmp("sdk-capture")).configFile);
    expect(loadSdkConfig(write(sdk, (c) => { c.capture = { "*": { args: { mode: "digest" } } }; })).capture?.["*"]?.args?.mode).toBe("digest");
    expect(() => loadSdkConfig(write(sdk, (c) => { c.capture = { "*": { arg: { mode: "digest" } } }; }))).toThrow('capture.*: unknown key "arg" (did you mean "args"?)');
    // a trusted registry key bound to a misspelt registry would have been bound to none
    const door = read(join(repo, "deploy/door/proxy/config/door.json"));
    expect(() => loadDoorConfig(write(door, (c) => { c.trustedRegistryKeys = [{ key: "registry.pub", registy: "https://registry.example" }]; }))).toThrow('trustedRegistryKeys.0: unknown key "registy" (did you mean "registry"?)');
  });

  it("check names an unknown key at any depth, not only at the top level", async () => {
    const f = buildFixture(tmp("check"));
    const file = write(read(f.configFile), (c) => { misspellHashOnly(c); c.log.keys = [f.gatewayPub]; });
    expect(await checkConfig(file)).toContainEqual({ level: "error", check: "config", message: 'log: unknown key "hashonly" (did you mean "hashOnly"?)' });
  });
});

// A config may say which version of the format it is written in. A later release that renames a key reads a new
// version, so this release refuses a config written for that one by its version, before its keys. A config without a
// version is version 1, so every config that loaded before still loads.
describe("a config's version", () => {
  it.each(CONFIGS)("$kind: version 1 or no version loads, and any other version is refused with the versions this release reads", ({ load, config }) => {
    expect(load(write(config(), (c) => { c.version = 1; })).version).toBe(1);
    expect(() => load(write(config(), (c) => { delete c.version; }))).not.toThrow();
    expect(() => load(write(config(), (c) => { c.version = 2; }))).toThrow("is not a valid config: version: this release reads config version 1, not 2");
    expect(() => load(write(config(), (c) => { c.version = "1"; }))).toThrow('version: this release reads config version 1, not "1"');
  });

  it("a config of a later version is told its version first, before the keys this release does not know", () => {
    const message = thrown(() => loadConfig(write(gatewayExample(), (c) => { c.version = 2; c.stict = true; })));
    expect(message).toMatch(/is not a valid config: version: this release reads config version 1, not 2; unknown key "stict"/);
  });

  it("check refuses a version this release does not read", async () => {
    const f = buildFixture(tmp("check-version"));
    expect(await checkConfig(write(read(f.configFile), (c) => { c.version = 2; }))).toContainEqual({ level: "error", check: "config", message: "version: this release reads config version 1, not 2" });
  });
});

type Def = { type: string; shape?: Record<string, z.core.$ZodType>; catchall?: z.core.$ZodType; innerType?: z.core.$ZodType; element?: z.core.$ZodType; options?: z.core.$ZodType[]; valueType?: z.core.$ZodType; in?: z.core.$ZodType; out?: z.core.$ZodType };

/** The path of every object under `schema` that drops a key it does not know. A type the walk does not know fails the test. */
function lenientObjects(schema: z.core.$ZodType, path = "config"): string[] {
  const def = schema._zod.def as Def;
  switch (def.type) {
    case "object":
      return [
        ...(def.catchall?._zod.def.type === "never" ? [] : [path]),
        ...Object.entries(def.shape!).flatMap(([key, s]) => lenientObjects(s, `${path}.${key}`)),
      ];
    case "optional":
    case "nullable":
    case "default":
    case "prefault":
      return lenientObjects(def.innerType!, path);
    case "array":
      return lenientObjects(def.element!, `${path}[]`);
    case "union":
      return def.options!.flatMap((s, i) => lenientObjects(s, `${path}|${i}`));
    case "record":
      return lenientObjects(def.valueType!, `${path}.*`);
    case "pipe":
      return [...lenientObjects(def.in!, path), ...lenientObjects(def.out!, path)];
    case "intersection":
      return [`${path} (an intersection of objects drops keys, or refuses every value when they are strict)`];
    case "string":
    case "number":
    case "boolean":
    case "enum":
    case "literal":
    case "unknown":
    case "transform":
      return [];
    default:
      throw new Error(`the walk does not know the zod type "${def.type}" at ${path}`);
  }
}

describe("every config schema", () => {
  it("the walk finds a plain object at any depth, and an intersection", () => {
    expect(lenientObjects(z.object({ a: z.strictObject({ b: z.array(z.object({})).optional() }) }))).toEqual(["config", "config.a.b[]"]);
    expect(lenientObjects(z.strictObject({ u: z.union([z.string(), z.object({}).and(z.object({}))]) }))).toEqual(["config.u|1 (an intersection of objects drops keys, or refuses every value when they are strict)"]);
  });

  it.each([
    ["gateway", GatewayConfigSchema],
    ["door", DoorConfigSchema],
    ["egress witness", EgressConfigSchema],
    ["ACS guardian", AcsGuardianConfigSchema],
    ["SDK", SdkConfigSchema],
  ] as const)("%s: every object, at every depth, refuses a key it does not know", (_kind, schema) => {
    expect(lenientObjects(schema)).toEqual([]);
  });
});

describe("an approval rule asked in a channel", () => {
  const base = () => {
    const fx = buildFixture(tmp("channels"));
    const raw = read(fx.configFile);
    const channels = { consoleUrl: "https://console.example.com/", slack: { tokenEnv: "T", signingSecretEnv: "S", teamId: "T0TEAM1" } };
    const rule = { tool: "stripe.refund", channel: { slack: { to: "C0APPROVE", approvers: ["U0ALICE", "U0BOB"] }, mode: "answer" } };
    return { fx, raw, approvals: { trustedKeys: [], usedDir: "used", requests: { dir: "requests" }, channels, tools: [rule] } as Record<string, any> };
  };
  const messages = (approvals: Record<string, any>) => {
    const { raw } = base();
    const r = GatewayConfigSchema.safeParse({ ...raw, approvals });
    return r.success ? [] : r.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`);
  };
  const withRule = (edit: (a: Record<string, any>) => void) => { const { approvals } = base(); edit(approvals); return approvals; };

  it("accepts a rule answered in Slack, and one that only links", () => {
    expect(messages(base().approvals)).toEqual([]);
    expect(messages(withRule((a) => { a.tools[0].channel.mode = "link"; a.trustedKeys = ["keys/principal.pub"]; delete a.channels.slack.signingSecretEnv; delete a.channels.slack.teamId; }))).toEqual([]);
  });

  it("accepts a Jira rule in link mode without a user, for Data Center, and in answer mode with one", () => {
    const jira = (user: boolean, mode: string) => withRule((a) => { a.trustedKeys = ["keys/principal.pub"]; a.tools[0].channel = { mode, jira: { serviceDeskId: "1", requestTypeId: "2", approvers: ["acc-1"] } }; a.channels = { consoleUrl: "https://console.example.com/", jira: { url: "https://jira.example.com", tokenEnv: "J", ...(user ? { user: "bot@example.com" } : {}) } }; });
    expect(messages(jira(false, "link"))).toEqual([]);
    expect(messages(jira(true, "answer"))).toEqual([]);
  });

  it("names the path of a key it does not know, under the channel", () => {
    const m = messages(withRule((a) => { a.tools[0].channel.slack.aprovers = ["U0ALICE"]; }));
    expect(m.join("\n")).toMatch(/tools\.0\.channel\.slack/);
    expect(messages(withRule((a) => { a.channels.slack.tokenEnvv = "x"; })).join("\n")).toMatch(/channels\.slack/);
  });

  it.each<[string, (a: Record<string, any>) => void, RegExp]>([
    ["link mode without a trusted key", (a) => { a.tools[0].channel.mode = "link"; }, /trustedKeys needs a key/],
    ["a rule that asks through the IdP and a channel", (a) => { a.tools[0].idp = { approver: "x" }; }, /the IdP or in a channel, not both/],
    ["a channel without a request directory", (a) => { delete a.requests; }, /needs approvals.requests/],
    ["a channel without its vendor's settings", (a) => { delete a.channels.slack; }, /settings of its vendor/],
    ["a channel that names two vendors", (a) => { a.tools[0].channel.jira = { serviceDeskId: "1", requestTypeId: "2" }; }, /exactly one of slack, jira, or servicenow/],
    ["an approver listed twice", (a) => { a.tools[0].channel.slack.approvers = ["U0ALICE", "U0ALICE"]; }, /each approver is listed once/],
    ["fewer approvers than minApprovers in answer mode", (a) => { a.tools[0].minApprovers = 2; a.tools[0].channel.slack.approvers = ["U0ALICE"]; }, /at least minApprovers approvers/],
    ["a Slack rule in answer mode without a signing secret", (a) => { delete a.channels.slack.signingSecretEnv; }, /signingSecretEnv and teamId/],
    ["a Slack rule in answer mode without a team", (a) => { delete a.channels.slack.teamId; }, /signingSecretEnv and teamId/],
    ["a Jira rule in answer mode against Data Center (a Bearer token, no user)", (a) => { a.tools[0].channel = { mode: "answer", jira: { serviceDeskId: "1", requestTypeId: "2", approvers: ["acc-1"] } }; a.channels = { consoleUrl: "https://console.example.com/", jira: { url: "https://jira.example.com", tokenEnv: "J" } }; }, /Jira rule in answer mode needs channels.jira.user, the Jira Cloud account.s email; answer mode does not work with Data Center/],
    ["a window longer than the approval lifetime", (a) => { a.channels.expiresSeconds = 7200; }, /expiresSeconds is at most maxLifetimeSeconds/],
    ["a console URL with a query", (a) => { a.channels.consoleUrl = "https://console.example.com/?x=1"; }, /no user name, password, query, or fragment/],
    ["a console URL over plain http to another host", (a) => { a.channels.consoleUrl = "http://console.example.com/"; }, /https, or http to localhost/],
    ["a Slack channel id that is not one", (a) => { a.tools[0].channel.slack.to = "general"; }, /Invalid string|regex|pattern/i],
  ])("refuses %s", (_name, edit, expected) => {
    expect(messages(withRule(edit)).join("\n")).toMatch(expected);
  });
});
