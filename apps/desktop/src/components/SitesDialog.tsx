import { Globe, ListFilter, MapPin, Network, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { ScrollFade } from "@/components/ui/scroll-fade";
import { groupHosts, hostKey, hostKind, type SiteGroup, validHost } from "@/lib/hosts";
import { cn } from "@/lib/utils";

function Remove({ label, onClick, className }: { label: string; onClick: () => void; className?: string }) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      onClick={onClick}
      className={cn(
        "flex size-7 shrink-0 cursor-pointer items-center justify-center rounded-md text-dim hover:bg-accent hover:text-foreground",
        className,
      )}
    >
      <X className="size-3.5" />
    </button>
  );
}

/** Whether one kind of name is covered. The only rule left stays on:
 * removing the site is what the row's own button is for. */
function Toggle({ on, locked, label, title, onClick }: { on: boolean; locked: boolean; label: string; title: string; onClick: () => void }) {
  return (
    <button
      type="button"
      aria-pressed={on}
      aria-disabled={locked}
      title={title}
      onClick={() => !locked && onClick()}
      className={cn(
        "h-6 cursor-pointer rounded-md border px-2 text-[12px] font-medium outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50",
        on ? "border-zinc-600 bg-accent text-foreground" : "border-dashed text-dim hover:text-foreground",
        locked && "cursor-default",
      )}
    >
      {label}
    </button>
  );
}

function SiteRow({
  group: g,
  onChange,
}: {
  group: SiteGroup;
  /** Remove and add rules in one go. */
  onChange: (remove: string[], add?: string) => void;
}) {
  const tld = !g.site.includes(".");
  const flip = (rule: string | undefined, add: string) => (rule ? onChange([rule]) : onChange([], add));
  return (
    <>
      <div className="flex min-h-7 items-center gap-2">
        <Globe className="size-3.5 shrink-0 text-dim" />
        <span className="selectable min-w-0 flex-1 truncate font-mono text-[13px]" title={g.site}>
          {tld ? `*.${g.site}` : g.site}
        </span>
        {tld ? (
          <span className="text-xs text-muted-foreground">Every .{g.site} site</span>
        ) : (
          <span className="flex shrink-0 gap-1">
            <Toggle
              label="Domain"
              title={`${g.site} itself`}
              on={!!g.exact}
              locked={!!g.exact && !g.wildcard && !g.subdomains.length}
              onClick={() => flip(g.exact, g.site)}
            />
            <Toggle
              label="Subdomains"
              title={`Every subdomain, *.${g.site}`}
              on={!!g.wildcard}
              locked={!!g.wildcard && !g.exact && !g.subdomains.length}
              onClick={() => flip(g.wildcard, `*.${g.site}`)}
            />
          </span>
        )}
        <Remove
          label={`Remove ${g.site}${g.subdomains.length ? " and its subdomains" : ""}`}
          onClick={() => onChange([g.exact, g.wildcard, ...g.subdomains].filter((h) => h !== undefined))}
        />
      </div>
      {g.subdomains.length > 0 && (
        <ul className="ml-[6px] grid grid-cols-[minmax(0,1fr)] border-l pl-[15px]">
          {g.subdomains.map((h) => (
            <li key={h} className="flex h-7 items-center gap-2">
              <span className={cn("selectable min-w-0 truncate font-mono text-xs", g.wildcard ? "text-dim" : "text-muted-foreground")} title={h}>
                {h}
              </span>
              {g.wildcard && <span className="shrink-0 text-[12px] text-dim">already covered</span>}
              <Remove label={`Remove ${h}`} onClick={() => onChange([h])} className="ml-auto" />
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

function Heading({ children, count }: { children: React.ReactNode; count: number }) {
  return (
    <h3 className="flex items-center gap-1.5 pt-1 pb-1 text-xs font-medium text-muted-foreground">
      {children}
      <span className="text-dim tabular-nums">{count}</span>
    </h3>
  );
}

const ROW = "border-b py-1.5 transition-colors duration-500 last:border-0";

/** The split rules for sites, one row per site, with room to read them. */
export function SitesDialog({
  open,
  onOpenChange,
  hosts,
  exclude,
  onChange,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  hosts: string[];
  exclude: boolean;
  onChange: (hosts: string[]) => void;
}) {
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  /** Just added, to scroll to and point out: rows are sorted by name. */
  const [added, setAdded] = useState<string | null>(null);
  const addedRow = useRef<HTMLLIElement>(null);

  const { sites, addresses } = useMemo(() => groupHosts(hosts), [hosts]);
  const q = filter.trim().toLowerCase();
  const rules = (g: SiteGroup) => [g.site, g.exact, g.wildcard, ...g.subdomains].filter((h) => h !== undefined);
  const shownSites = q ? sites.filter((g) => rules(g).some((h) => h.toLowerCase().includes(q))) : sites;
  const shownAddresses = q ? addresses.filter((h) => h.toLowerCase().includes(q)) : addresses;

  useEffect(() => {
    if (!added) return;
    addedRow.current?.scrollIntoView({ block: "nearest" });
    const t = setTimeout(() => setAdded(null), 1500);
    return () => clearTimeout(t);
  }, [added]);

  function add() {
    const items = text.split(/[\s,]+/).filter(Boolean);
    if (items.length === 0) return;
    const bad = items.find((h) => !validHost(h));
    if (bad) {
      setError(`${bad} isn't a domain, IP address or network.`);
      return;
    }
    const next = [...hosts];
    for (const h of items) if (!next.some((x) => hostKey(x) === hostKey(h))) next.push(h);
    if (next.length > hosts.length) onChange(next);
    setText("");
    setError(null);
    setFilter("");
    setAdded(hostKey(items[items.length - 1]));
  }

  function change(remove: string[], rule?: string) {
    const next = hosts.filter((h) => !remove.includes(h));
    onChange(rule ? [...next, rule] : next);
  }

  const row = (isNew: boolean) => ({
    ref: isNew ? addedRow : undefined,
    className: cn(ROW, isNew && "bg-subtle"),
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="h-full max-w-none grid-cols-[minmax(0,1fr)] grid-rows-[auto_auto_minmax(0,1fr)] gap-3">
        <DialogHeader>
          <DialogTitle>Sites and IP ranges</DialogTitle>
          <DialogDescription>{exclude ? "These skip the VPN." : "Only these use the VPN."}</DialogDescription>
        </DialogHeader>

        <div className="grid gap-2">
          <div className="flex gap-2">
            <Input
              value={text}
              onChange={(e) => {
                setText(e.target.value);
                setError(null);
              }}
              onKeyDown={(e) => e.key === "Enter" && add()}
              placeholder="e.g. example.com, *.ir, 10.0.0.0/8"
              aria-label="Domain, IP address or network"
              className="h-8 font-mono text-xs"
            />
            <Button size="sm" onClick={add}>
              Add
            </Button>
          </div>
          {error && <p className="text-xs text-destructive">{error}</p>}
          {sites.length + addresses.length > 8 && (
            <label className="flex h-8 items-center gap-2 rounded-md border px-2.5 text-dim focus-within:border-ring">
              <ListFilter className="size-3.5" />
              <input
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                placeholder="Filter"
                aria-label="Filter sites and IP ranges"
                className="min-w-0 flex-1 bg-transparent font-mono text-xs text-foreground outline-none placeholder:font-sans placeholder:text-dim"
              />
            </label>
          )}
        </div>

        <ScrollFade className="scroll-gutter overflow-y-auto">
          {hosts.length === 0 && (
            <p className="py-10 text-center text-xs text-muted-foreground">
              Nothing listed yet. Add a site, an IP address or a network.
            </p>
          )}
          {q && shownSites.length + shownAddresses.length === 0 && (
            <p className="py-10 text-center text-xs text-muted-foreground">Nothing matches.</p>
          )}
          {shownSites.length > 0 && (
            <section>
              <Heading count={shownSites.length}>Sites</Heading>
              <ul>
                {shownSites.map((g) => (
                  <li key={g.site} {...row(!!added && rules(g).slice(1).some((h) => hostKey(h) === added))}>
                    <SiteRow group={g} onChange={change} />
                  </li>
                ))}
              </ul>
            </section>
          )}
          {shownAddresses.length > 0 && (
            <section className={cn(shownSites.length > 0 && "pt-3")}>
              <Heading count={shownAddresses.length}>IP addresses and networks</Heading>
              <ul>
                {shownAddresses.map((h) => {
                  const Icon = hostKind(h) === "CIDR" ? Network : MapPin;
                  return (
                    <li key={h} {...row(hostKey(h) === added)}>
                      <div className="flex h-7 items-center gap-2">
                        <Icon className="size-3.5 shrink-0 text-dim" />
                        <span className="selectable min-w-0 flex-1 truncate font-mono text-[13px]">{h}</span>
                        <Remove label={`Remove ${h}`} onClick={() => change([h])} />
                      </div>
                    </li>
                  );
                })}
              </ul>
            </section>
          )}
        </ScrollFade>
      </DialogContent>
    </Dialog>
  );
}
