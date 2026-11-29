import { Check, GripVertical, Star } from "lucide-react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type * as React from "react";

import type { Profile } from "@/lib/api";
import { cn } from "@/lib/utils";

export type Latency = number | null | undefined; // undefined: not measured yet, null: timeout

function bars(ms: Latency): number {
  if (ms === null) return 0;
  if (ms === undefined) return -1;
  if (ms < 90) return 3;
  if (ms < 150) return 2;
  return 1;
}

function LatencyBars({ ms }: { ms: Latency }) {
  const n = bars(ms);
  return (
    <span className="flex h-[11px] items-end gap-0.5" aria-hidden="true">
      {[4, 7, 11].map((h, i) => (
        <span
          key={h}
          className={cn("w-[3px] rounded-[1px]", i < n ? "bg-zinc-300" : "bg-zinc-700")}
          style={{ height: h }}
        />
      ))}
    </span>
  );
}

/** The nearest ancestor that scrolls vertically (the list's ScrollFade). */
function scrollParent(el: HTMLElement): HTMLElement {
  for (let n = el.parentElement; n; n = n.parentElement) {
    const o = getComputedStyle(n).overflowY;
    if (o === "auto" || o === "scroll") return n;
  }
  return document.documentElement;
}

type Pending = { id: string; ids: string[]; index: number; pointerId: number; startY: number };
type Active = Pending & {
  el: HTMLElement;
  scroller: HTMLElement;
  startScroll: number;
  tops: number[];
  heights: number[];
  y: number;
  raf: number;
  view?: DragView;
};
type DragView = { id: string; group: string[]; from: number; over: number; dy: number; h: number };

const THRESHOLD = 5;
const EDGE = 36;

export function LocationList({
  profiles,
  selectedId,
  latency,
  favorites,
  onPick,
  onToggleFavorite,
  onReorder,
}: {
  profiles: Profile[];
  selectedId: string | null;
  latency: Record<string, Latency>;
  favorites: Set<string>;
  onPick: (p: Profile) => void;
  onToggleFavorite: (p: Profile) => void;
  /** Called with every listed id in the new order; leave out to turn reordering off. */
  onReorder?: (ids: string[]) => void;
}) {
  const groups = new Map<string, Profile[]>();
  for (const p of profiles) {
    const list = groups.get(p.group) ?? [];
    list.push(p);
    groups.set(p.group, list);
  }

  const rows = useRef(new Map<string, HTMLDivElement>());
  const pending = useRef<Pending | null>(null);
  const active = useRef<Active | null>(null);
  const suppressClick = useRef(false);
  const refocus = useRef<string | null>(null);
  const [view, setView] = useState<DragView | null>(null);

  useEffect(() => () => cancelAnimationFrame(active.current?.raf ?? 0), []);

  // Moving a row with the keyboard re-inserts it; keep focus on it.
  useLayoutEffect(() => {
    const id = refocus.current;
    if (!id) return;
    refocus.current = null;
    rows.current.get(id)?.querySelector("button")?.focus();
  });

  function commit(group: string[], from: number, to: number) {
    if (!onReorder || from === to) return;
    const moved = [...group];
    const [id] = moved.splice(from, 1);
    moved.splice(to, 0, id);
    const all: string[] = [];
    for (const items of groups.values()) {
      if (items.some((p) => p.id === id)) all.push(...moved);
      else all.push(...items.map((p) => p.id));
    }
    onReorder(all);
  }

  function measure(a: Active) {
    const dy0 = a.y + a.scroller.scrollTop - (a.startY + a.startScroll);
    const last = a.ids.length - 1;
    // Keep the row inside its group.
    const dy = Math.min(Math.max(dy0, a.tops[0] - a.tops[a.index]), a.tops[last] - a.tops[a.index]);
    const center = a.tops[a.index] + a.heights[a.index] / 2 + dy;
    let over = a.index;
    // Non-strict, so the clamped row can still reach the ends.
    for (let j = a.index + 1; j <= last; j++) if (center >= a.tops[j] + a.heights[j] / 2) over = j;
    for (let j = a.index - 1; j >= 0; j--) if (center <= a.tops[j] + a.heights[j] / 2) over = j;
    a.view = { id: a.id, group: a.ids, from: a.index, over, dy, h: a.heights[a.index] };
    setView(a.view);
  }

  function tick() {
    const a = active.current;
    if (!a) return;
    const box = a.scroller.getBoundingClientRect();
    const speed = a.y < box.top + EDGE ? -(box.top + EDGE - a.y) / 3 : a.y > box.bottom - EDGE ? (a.y - box.bottom + EDGE) / 3 : 0;
    if (speed) {
      a.scroller.scrollTop += Math.max(-12, Math.min(12, speed));
      measure(a);
    }
    a.raf = requestAnimationFrame(tick);
  }

  function start(e: React.PointerEvent<HTMLDivElement>, p: Pending) {
    const el = e.currentTarget;
    try {
      el.setPointerCapture(p.pointerId);
    } catch {
      /* pointer already gone */
    }
    const scroller = scrollParent(el);
    const startScroll = scroller.scrollTop;
    const tops: number[] = [];
    const heights: number[] = [];
    for (const id of p.ids) {
      const r = rows.current.get(id)!.getBoundingClientRect();
      tops.push(r.top + startScroll);
      heights.push(r.height);
    }
    const a: Active = { ...p, el, scroller, startScroll, tops, heights, y: e.clientY, raf: 0 };
    active.current = a;
    a.raf = requestAnimationFrame(tick);
    measure(a);
  }

  function finish(drop: boolean) {
    const a = active.current;
    pending.current = null;
    if (!a) return;
    active.current = null;
    cancelAnimationFrame(a.raf);
    if (a.el.hasPointerCapture(a.pointerId)) a.el.releasePointerCapture(a.pointerId);
    suppressClick.current = true;
    setTimeout(() => (suppressClick.current = false), 0);
    // From the ref: the last move may not have rendered yet.
    if (drop && a.view) commit(a.view.group, a.view.from, a.view.over);
    setView(null);
  }

  function shift(i: number, group: string[]): number {
    if (!view || view.group !== group) return 0;
    if (group[i] === view.id) return view.dy;
    if (view.from < view.over && i > view.from && i <= view.over) return -view.h;
    if (view.from > view.over && i >= view.over && i < view.from) return view.h;
    return 0;
  }

  return (
    <div
      className="flex flex-col"
      onClickCapture={(e) => {
        // The click that ends a drag is not a pick.
        if (!suppressClick.current) return;
        e.stopPropagation();
        e.preventDefault();
      }}
    >
      {[...groups.entries()].map(([group, items]) => {
        const ids = view && items.some((p) => p.id === view.id) ? view.group : items.map((p) => p.id);
        return (
          <section key={group} aria-label={group}>
            <div className="flex justify-between px-2.5 pt-2.5 pb-1 text-xs font-medium text-dim">
              <span>{group}</span>
              <span>{items.length}</span>
            </div>
            {items.map((p, index) => {
              const ms = latency[p.id];
              const on = p.id === selectedId;
              const fav = favorites.has(p.id);
              const dragged = view?.id === p.id;
              const dy = shift(index, ids);
              return (
                <div
                  key={p.id}
                  ref={(el) => {
                    if (el) rows.current.set(p.id, el);
                    else rows.current.delete(p.id);
                  }}
                  onPointerDown={(e) => {
                    if (!onReorder || e.button !== 0 || items.length < 2) return;
                    pending.current = { id: p.id, ids: items.map((x) => x.id), index, pointerId: e.pointerId, startY: e.clientY };
                  }}
                  onPointerMove={(e) => {
                    const a = active.current;
                    if (a) {
                      a.y = e.clientY;
                      measure(a);
                      return;
                    }
                    const q = pending.current;
                    if (!q || q.pointerId !== e.pointerId) return;
                    if (!(e.buttons & 1)) pending.current = null; // released outside the list
                    else if (Math.abs(e.clientY - q.startY) > THRESHOLD) start(e, q);
                  }}
                  onPointerUp={() => finish(true)}
                  onPointerCancel={() => finish(false)}
                  onLostPointerCapture={() => active.current && finish(true)}
                  onKeyDown={(e) => {
                    if (!onReorder || !e.altKey || (e.key !== "ArrowUp" && e.key !== "ArrowDown")) return;
                    e.preventDefault();
                    const to = e.key === "ArrowUp" ? index - 1 : index + 1;
                    if (to < 0 || to >= items.length) return;
                    refocus.current = p.id;
                    commit(items.map((x) => x.id), index, to);
                  }}
                  style={dy ? { transform: `translateY(${dy}px)` } : undefined}
                  className={cn(
                    "group relative flex w-full items-center gap-3 rounded-lg px-2.5 py-2 text-left",
                    view && !dragged ? "transition-[transform,background-color] duration-150" : "transition-colors",
                    dragged
                      ? "z-10 cursor-grabbing bg-accent shadow-[0_8px_24px_rgb(0_0_0/0.5)] ring-1 ring-border"
                      : on
                        ? "bg-accent"
                        : view
                          ? ""
                          : "hover:bg-subtle",
                  )}
                >
                  {onReorder && items.length > 1 && (
                    <GripVertical
                      aria-hidden="true"
                      className={cn(
                        "absolute top-1/2 -left-0.5 size-3 -translate-y-1/2 text-muted-foreground transition-opacity",
                        dragged ? "opacity-100" : "opacity-0 group-hover:opacity-100",
                      )}
                    />
                  )}
                  <button
                    type="button"
                    onClick={() => onPick(p)}
                    title={onReorder && items.length > 1 ? "Drag to reorder (Alt+↑/↓)" : undefined}
                    className="flex min-w-0 flex-1 cursor-pointer items-center gap-3 text-left outline-none"
                  >
                    <span className="flex h-5 w-[30px] shrink-0 items-center justify-center rounded-[5px] border font-mono text-[11px] font-medium text-zinc-300">
                      {p.country ?? "--"}
                    </span>
                    <span className="flex min-w-0 flex-1 flex-col gap-px">
                      <span className="truncate text-[13.5px] font-medium">{p.name}</span>
                      <span className="truncate font-mono text-[12px] text-dim">
                        {p.proto.toUpperCase()} {p.remote_port} · {p.remote_host}
                      </span>
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onToggleFavorite(p)}
                    aria-label={fav ? `Remove ${p.name} from favorites` : `Add ${p.name} to favorites`}
                    aria-pressed={fav}
                    className={cn(
                      "cursor-pointer rounded p-0.5 text-muted-foreground transition-opacity hover:text-foreground",
                      fav ? "opacity-100" : "opacity-0 group-hover:opacity-100 focus-visible:opacity-100",
                    )}
                  >
                    <Star className="size-3" fill={fav ? "currentColor" : "none"} />
                  </button>
                  <LatencyBars ms={ms} />
                  <span
                    className={cn(
                      "w-[52px] text-right text-xs tabular-nums",
                      ms === null ? "text-destructive" : "text-muted-foreground",
                    )}
                  >
                    {ms === undefined ? "…" : ms === null ? "Timeout" : `${ms} ms`}
                  </span>
                  <span className="flex w-3.5 justify-end">{on && <Check className="size-3.5" />}</span>
                </div>
              );
            })}
          </section>
        );
      })}
    </div>
  );
}
