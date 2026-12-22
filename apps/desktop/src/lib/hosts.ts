/** Site rules as the user types them: domains, `*.` wildcards, addresses
 * and networks. The daemon has the last word on what they mean. */

export type HostKind = "CIDR" | "IP" | "Wildcard" | "Domain";

export function hostKind(h: string): HostKind {
  if (h.includes("/")) return "CIDR";
  if (/^[0-9.]+$/.test(h) || (h.includes(":") && /^[0-9a-fA-F:.]+$/.test(h))) return "IP";
  if (h.startsWith("*.")) return "Wildcard";
  return "Domain";
}

/** Rules that mean the same: case and a trailing dot don't matter. */
export function hostKey(h: string): string {
  return h.toLowerCase().replace(/\.$/, "");
}

export function validHost(h: string): boolean {
  const kind = hostKind(h);
  if (kind === "CIDR") {
    const [addr, len] = h.split("/");
    const n = Number(len);
    return /^[0-9a-fA-F:.]+$/.test(addr) && Number.isInteger(n) && n >= 0 && n <= (addr.includes(":") ? 128 : 32);
  }
  if (kind === "IP") return true;
  return /^(\*\.)?[a-zA-Z0-9_-]+(\.[a-zA-Z0-9_-]+)*\.?$/.test(h);
}

/** A site and every rule about it. */
export interface SiteGroup {
  /** `example.com`, or `ir` for a whole TLD. */
  site: string;
  /** The rule for the name itself, as listed. */
  exact?: string;
  /** The rule for every subdomain (`*.site`), as listed. */
  wildcard?: string;
  /** Rules for particular subdomains, as listed. */
  subdomains: string[];
}

/** Second-level names registries sell names under, as in `example.co.uk`. */
const REGISTRY = new Set(["ac", "co", "com", "edu", "gob", "gov", "gouv", "id", "mil", "ne", "net", "or", "org", "sch"]);

const bare = (h: string) => hostKey(h).replace(/^\*\./, "");

/** The site a name belongs to: `a.b.example.com` → `example.com`. */
function siteOf(name: string, listed: Set<string>): string {
  const labels = name.split(".");
  if (labels.length <= 2) return name;
  const two = labels.slice(-2).join(".");
  // `*.gov.ir` in the list makes gov.ir a site of its own.
  const underRegistry = labels[labels.length - 1].length === 2 && REGISTRY.has(labels[labels.length - 2]);
  return underRegistry && !listed.has(two) ? labels.slice(-3).join(".") : two;
}

/** One group per site, sorted; addresses and networks apart. */
export function groupHosts(hosts: string[]): { sites: SiteGroup[]; addresses: string[] } {
  const names = hosts.filter((h) => hostKind(h) === "Domain" || hostKind(h) === "Wildcard");
  const listed = new Set(names.map(bare));
  const groups = new Map<string, SiteGroup>();
  for (const h of names) {
    const name = bare(h);
    const site = siteOf(name, listed);
    let g = groups.get(site);
    if (!g) groups.set(site, (g = { site, subdomains: [] }));
    if (name !== site) g.subdomains.push(h);
    else if (hostKind(h) === "Wildcard") g.wildcard = h;
    else g.exact = h;
  }
  const byName = (a: string, b: string) => a.localeCompare(b, "en", { numeric: true });
  // Whole TLDs first: they cover the most.
  const tld = (g: SiteGroup) => Number(!g.site.includes("."));
  const sites = [...groups.values()].sort((a, b) => tld(b) - tld(a) || byName(a.site, b.site));
  for (const g of sites) g.subdomains.sort((a, b) => byName(bare(a), bare(b)));
  return { sites, addresses: hosts.filter((h) => !names.includes(h)).sort(byName) };
}
