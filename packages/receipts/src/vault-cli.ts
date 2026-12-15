// agent-custody vault put, connect, list, remove, rekey: how each user's own credential for an upstream gets into the
// vault, and what an operator can do with it. Nothing here prints a token, a refresh token, a code, or a key. Run
// as the OS user that the gateway runs as: the files are 0600.
import { parseArgs } from "node:util";
import { loadConfig, type GatewayConfig, type VaultOAuthConfig } from "./config.ts";
import { BEARER } from "./token-exchange.ts";
import { openVault, type VaultOwner } from "./vault.ts";
import { newVerifier } from "./vault-oauth.ts";

export const VAULT_USAGE = `usage: agent-custody vault <command> --config <gateway.json>
  put     --upstream <name> --subject <sub> --value-env NAME   store the token in that environment variable for the user
  connect --upstream <name> --subject <sub> [--name "Alex Doe"] [--expires 15m]
                                                               print a single-use link for the user's consent at the upstream
  list    [--json]                                             the entries: owners, sources, times; never a value
  remove  --upstream <name> --subject <sub>                    delete the user's entry
  rekey                                                        rewrite every entry under the current key`;

const MAX_NAME_LENGTH = 100;
const DEFAULT_LINK_SECONDS = 15 * 60;
const MAX_LINK_SECONDS = 24 * 3600;

function linkSeconds(text: string): number {
  const m = /^(\d+)([smh])$/.exec(text.trim());
  if (!m || Number(m[1]) <= 0) throw new Error(`--expires takes 90s, 10m, or 1h; got "${text}"`);
  const seconds = Number(m[1]) * { s: 1, m: 60, h: 3600 }[m[2] as "s" | "m" | "h"];
  if (seconds > MAX_LINK_SECONDS) throw new Error("--expires is at most 24h");
  return seconds;
}

function linkName(text: string): string {
  if ([...text].length > MAX_NAME_LENGTH) throw new Error(`--name is at most ${MAX_NAME_LENGTH} characters`);
  // U+200C and U+200D stay: names in Sinhala, Persian and other scripts need them
  if (!text.trim() || /[\p{Cc}\p{Cs}\p{Co}\p{Zl}\p{Zp}\u061C\u200B\u200E\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/u.test(text)) throw new Error("--name is not empty, and has no control, text-direction, or zero-width-space characters");
  return text;
}

/** the upstream named, with its vault block, and whose credential it is */
function vaultedUpstream(cfg: GatewayConfig, name: string, subject: string): { owner: VaultOwner; oauth: VaultOAuthConfig | undefined } {
  const list = cfg.upstreams ?? (cfg.upstream ? [{ name: "upstream", ...cfg.upstream }] : []);
  const u = list.find((x) => ("name" in x ? x.name : "upstream") === name);
  if (!u) throw new Error(`the config has no upstream named ${name}`);
  const credential = "rest" in u ? u.rest.credential : "a2a" in u ? u.a2a.credential : "url" in u ? u.credential : undefined;
  if (!credential?.vault) throw new Error(`upstream ${name} has no credential.vault in the config`);
  return { owner: { upstream: name, issuer: cfg.oauth!.issuer, subject }, oauth: credential.vault.oauth };
}

export async function vaultCommand(args: string[]): Promise<number> {
  const [sub, ...rest] = args;
  if (!sub || !["put", "connect", "list", "remove", "rekey"].includes(sub)) {
    console.error(VAULT_USAGE);
    return 2;
  }
  const { values } = parseArgs({ args: rest, options: { config: { type: "string" }, upstream: { type: "string" }, subject: { type: "string" }, "value-env": { type: "string" }, expires: { type: "string" }, name: { type: "string" }, json: { type: "boolean" } } });
  const need = (...flags: string[]) => {
    if (!flags.every((f) => (values as Record<string, unknown>)[f])) throw new Error(`vault ${sub} needs ${flags.map((f) => `--${f}`).join(", ").replace(/, ([^,]*)$/, ", and $1")}`);
  };
  need("config", ...(sub === "put" ? ["upstream", "subject", "value-env"] : sub === "connect" || sub === "remove" ? ["upstream", "subject"] : []));
  const cfg = loadConfig(values.config!);
  if (!cfg.vault) throw new Error("the config has no vault");
  const vault = openVault(cfg.vault);
  switch (sub) {
    case "put": {
      const { owner } = vaultedUpstream(cfg, values.upstream!, values.subject!);
      const value = process.env[values["value-env"]!];
      if (!value) throw new Error(`environment variable ${values["value-env"]} is not set`);
      if (!BEARER.test(value)) throw new Error(`environment variable ${values["value-env"]} does not hold a token that can be sent as a bearer token`);
      const entry = await vault.locked(owner, 10_000, () => vault.write(owner, "operator", { accessToken: value }));
      console.log(`stored a credential for upstream ${owner.upstream}, subject ${owner.subject} (entry ${entry.id}, put by an operator); the value is not printed`);
      return 0;
    }
    case "connect": {
      const { owner, oauth } = vaultedUpstream(cfg, values.upstream!, values.subject!);
      if (!oauth) throw new Error(`upstream ${owner.upstream} has no credential.vault.oauth in the config, so a user cannot consent to it; use vault put`);
      const seconds = values.expires ? linkSeconds(values.expires) : DEFAULT_LINK_SECONDS;
      const verifier = newVerifier();
      const until = Date.now() + seconds * 1000;
      const state = vault.beginConsent(owner, verifier, until, values.name === undefined ? undefined : linkName(values.name));
      const link = new URL(oauth.redirectUri);
      link.searchParams.set("link", state);
      console.log(link.toString());
      console.error(`send this link to ${owner.subject} only, and tell them to open only a link they asked for and never to forward it: the page it opens names ${values.name === undefined ? owner.subject : `${values.name} (${owner.subject})`} and asks for a confirmation, and whoever confirms and signs in at ${owner.upstream} binds that account to ${owner.subject} in this gateway's vault. It works once, until ${new Date(until).toISOString()}.`);
      return 0;
    }
    case "list": {
      const rows = vault.list().map(({ file: _file, ...row }) => row);
      if (values.json) {
        console.log(JSON.stringify(rows, null, 2));
        console.error(`${vault.pending()} consent link${vault.pending() === 1 ? "" : "s"} pending`);
        return 0;
      }
      for (const r of rows) console.log(`${r.id || "(unreadable)"}  upstream ${r.upstream}  subject ${r.subject}  ${r.source}  updated ${r.updatedAt}${r.expiresAt !== undefined ? `  expires ${new Date(r.expiresAt).toISOString()}` : ""}  ${r.refresh ? "refreshable" : "no refresh token"}  key ${r.key}${r.opens ? "" : "  DOES NOT OPEN"}`);
      console.log(`${rows.length} entr${rows.length === 1 ? "y" : "ies"}; ${vault.pending()} consent link${vault.pending() === 1 ? "" : "s"} pending`);
      return 0;
    }
    case "remove": {
      const { owner } = vaultedUpstream(cfg, values.upstream!, values.subject!);
      const removed = await vault.remove(owner);
      console.log(removed ? `removed the credential for upstream ${owner.upstream}, subject ${owner.subject}; revoke it at the upstream too` : `the vault holds none for upstream ${owner.upstream}, subject ${owner.subject}`);
      return removed ? 0 : 1;
    }
    default: {
      const r = await vault.rekey();
      console.log(`rewrote ${r.rewritten} entr${r.rewritten === 1 ? "y" : "ies"} under the current key; ${r.current} already were`);
      if (r.unreadable.length) {
        console.error(`${r.unreadable.length} file${r.unreadable.length === 1 ? "" : "s"} did not open and ${r.unreadable.length === 1 ? "was" : "were"} left as they are: ${r.unreadable.join(", ")}`);
        return 1;
      }
      return 0;
    }
  }
}
