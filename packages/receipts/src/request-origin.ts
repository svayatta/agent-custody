// Who may talk to a local server from a browser, and under which names. A page on any site can send a request to
// a port on the reader's machine or network, and DNS rebinding can make the page's own name lead there. So a request
// with an Origin that is not listed is refused, and so is one whose Host is not a name of the gateway. The two
// fronts of the gateway (gateway-http.ts, a2a.ts), the sidecar, and the memory package's review pages use these checks.
import { inRange } from "./addresses.ts";
import { normalizeAuthority } from "./web-bot-auth.ts";

export interface OriginOptions {
  /**
   * The origins of the browser pages the gateway serves, each `scheme://host[:port]`. A request with any other Origin
   * header gets 403, and with none listed so does every request that has one. A request without Origin is served.
   */
  allowedOrigins?: string[];
  /**
   * The Host values the gateway serves, each `host` or `host:port`, checked on any bind once set. Unset, the Host is
   * checked only on a loopback bind, where 127.0.0.1, localhost, and [::1] at the bound port are served.
   */
  allowedHosts?: string[];
}

export interface OriginChecks {
  /** why a request's Origin is refused, or null when it has none or it is listed */
  originRefusal(origin: string | undefined): string | null;
  /** why a request's Host is refused, or null when the Host is a name of this gateway or is not checked */
  hostRefusal(name: string | undefined): string | null;
  /** to call once the server listens: until then the Host is not checked */
  listening(address: string, port: number): void;
}

/** the server's name, and where its operator lists a host, for the text of a refusal */
export interface OriginNames {
  server: string;
  hosts: string;
}

const GATEWAY: OriginNames = { server: "gateway", hosts: "allowedHosts in the gateway config" };

/** the values of `--allow-host`, each checked to be a name or an address with an optional port */
export function hostNames(values: string[] | undefined): string[] {
  for (const h of values ?? []) if (!/^(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(:\d+)?$/i.test(h) || !URL.canParse(`http://${h}`)) throw new Error(`--allow-host takes a name or an address, with a port if clients send one, got "${h}"`);
  return values ?? [];
}

export function originChecks(opts: OriginOptions, names: OriginNames = GATEWAY): OriginChecks {
  const origins = new Set((opts.allowedOrigins ?? []).map((o) => new URL(o).origin));
  // undefined while the Host is not checked; set once the bound address is known
  let hosts: Set<string> | undefined;
  const originAllowed = (origin: string) => {
    const o = origin.toLowerCase();
    // only a serialised origin, as browsers send it: no path, query, fragment, or default port
    return URL.canParse(o) && new URL(o).origin === o && origins.has(o);
  };
  return {
    originRefusal: (origin) => (origin !== undefined && !originAllowed(origin) ? `the origin ${origin} may not use this ${names.server}: a browser client's origin must be in allowedOrigins in the gateway config` : null),
    hostRefusal: (name) => (hosts && (name === undefined || !hosts.has(normalizeAuthority(name))) ? `the Host ${name ?? "(none)"} is not a name of this ${names.server}: a name that clients use must be in ${names.hosts}` : null),
    listening(address, port) {
      // on any other bind a container or a proxy reaches the gateway under names it cannot know, so only allowedHosts is checked there
      const loopback = inRange(address, "127.0.0.0/8") || inRange(address, "::1");
      if (!loopback && !opts.allowedHosts) return;
      const local = loopback ? ["127.0.0.1", "localhost", "[::1]", address.includes(":") ? `[${address}]` : address].map((h) => `${h}:${port}`) : [];
      hosts = new Set([...local, ...(opts.allowedHosts ?? [])].map(normalizeAuthority));
    },
  };
}
