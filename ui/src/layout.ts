import { Graph } from './model';

// A small layered layout (Sugiyama): callers left, what they call right. Edges
// that span several layers get a slot in every layer they cross, so they run
// between the nodes instead of behind them.

export const NODE_W = 176;
export const NODE_H = 56;
const LAYER_GAP = 150;
const ROW_GAP = 26;
const LANE_H = 18;
const LANE_GAP = 4; // between two edges that run side by side
const PAD = 24;

export interface Point {
  x: number;
  y: number;
}

export interface Layout {
  width: number;
  height: number;
  nodes: Map<string, Point>; // top left corner
  // Way points between two nodes by pairKey, from its first node to its second.
  routes: Map<string, { from: string; points: Point[] }>;
}

export const pairKey = (a: string, b: string) => (a < b ? `${a}~${b}` : `${b}~${a}`);

interface Slot {
  id: string;
  lane: boolean;
  y: number;
}

export function layout(g: Graph): Layout {
  const ids = g.nodes.map((n) => n.id);
  const out = new Map<string, Set<string>>(ids.map((id) => [id, new Set()]));
  const weight = new Map<string, number>();
  g.edges.forEach((e) => {
    out.get(e.from)!.add(e.to);
    // Denied traffic decides the direction of a pair only if nothing else does.
    const k = `${e.from}>${e.to}`;
    weight.set(k, (weight.get(k) || 0) + (e.state === 'denied' ? 0.001 : 1) * e.connections);
  });

  // One direction per pair: the one that carries more.
  const dag = new Map<string, Set<string>>(ids.map((id) => [id, new Set()]));
  out.forEach((tos, a) =>
    tos.forEach((b) => {
      const there = weight.get(`${a}>${b}`) || 0;
      const back = weight.get(`${b}>${a}`) || 0;
      if (there > back || (there === back && a < b)) dag.get(a)!.add(b);
    }),
  );
  breakCycles(ids, dag);

  const rank = new Map<string, number>();
  const visit = (id: string): number => {
    const known = rank.get(id);
    if (known !== undefined) return known;
    let r = 0;
    dag.forEach((tos, from) => {
      if (tos.has(id)) r = Math.max(r, visit(from) + 1);
    });
    rank.set(id, r);
    return r;
  };
  ids.forEach(visit);
  // Sources sit next to the first thing they call, not at the far left.
  ids.forEach((id) => {
    const isSource = ![...dag.values()].some((tos) => tos.has(id));
    const tos = [...dag.get(id)!];
    if (isSource && tos.length > 0) rank.set(id, Math.min(...tos.map((t) => rank.get(t)!)) - 1);
  });
  // What is outside the cluster ends the map.
  const last = Math.max(0, ...rank.values());
  g.nodes.forEach((n) => {
    if (n.kind !== 'namespace' && n.id.endsWith(':to')) rank.set(n.id, Math.max(last, 1));
  });

  const layers: Slot[][] = Array.from({ length: Math.max(0, ...rank.values()) + 1 }, () => []);
  ids.forEach((id) => layers[rank.get(id)!].push({ id, lane: false, y: 0 }));

  // Neighbours by slot, through the lanes.
  const up = new Map<string, string[]>();
  const down = new Map<string, string[]>();
  const join = (a: string, b: string) => {
    down.set(a, [...(down.get(a) || []), b]);
    up.set(b, [...(up.get(b) || []), a]);
  };
  const chains = new Map<string, { from: string; slots: string[] }>();
  dag.forEach((tos, a) =>
    tos.forEach((b) => {
      const slots: string[] = [];
      let prev = a;
      for (let r = rank.get(a)! + 1; r < rank.get(b)!; r++) {
        const id = `lane:${a}>${b}#${r}`;
        layers[r].push({ id, lane: true, y: 0 });
        slots.push(id);
        join(prev, id);
        prev = id;
      }
      join(prev, b);
      chains.set(pairKey(a, b), { from: a, slots });
    }),
  );

  order(layers, up, down);
  place(layers, up, down);

  const byId = new Map<string, Point>();
  let height = 0;
  layers.forEach((layer, r) =>
    layer.forEach((s) => {
      byId.set(s.id, { x: PAD + r * (NODE_W + LAYER_GAP), y: s.y });
      height = Math.max(height, s.y + (s.lane ? LANE_H : NODE_H));
    }),
  );
  const routes: Layout['routes'] = new Map();
  chains.forEach((c, key) => {
    const points: Point[] = [];
    c.slots.forEach((id) => {
      const p = byId.get(id)!;
      points.push({ x: p.x, y: p.y + LANE_H / 2 }, { x: p.x + NODE_W, y: p.y + LANE_H / 2 });
    });
    routes.set(key, { from: c.from, points });
  });
  return {
    width: PAD * 2 + layers.length * NODE_W + (layers.length - 1) * LAYER_GAP,
    height: height + PAD,
    nodes: new Map(ids.map((id) => [id, byId.get(id)!])),
    routes,
  };
}

// Turns around the edges that close a cycle.
function breakCycles(ids: string[], dag: Map<string, Set<string>>) {
  const state = new Map<string, 'open' | 'done'>();
  const indegree = new Map(ids.map((id) => [id, 0]));
  dag.forEach((tos) => tos.forEach((t) => indegree.set(t, indegree.get(t)! + 1)));
  const turned: Array<[string, string]> = [];
  const walk = (id: string) => {
    state.set(id, 'open');
    [...dag.get(id)!].forEach((t) => {
      if (state.get(t) === 'open') {
        dag.get(id)!.delete(t);
        turned.push([t, id]);
      } else if (!state.has(t)) walk(t);
    });
    state.set(id, 'done');
  };
  [...ids].sort((a, b) => indegree.get(a)! - indegree.get(b)! || a.localeCompare(b)).forEach((id) => !state.has(id) && walk(id));
  turned.forEach(([a, b]) => dag.get(a)!.add(b));
}

// Fewer crossings: sort every layer by the mean position of its neighbours.
function order(layers: Slot[][], up: Map<string, string[]>, down: Map<string, string[]>) {
  const index = new Map<string, number>();
  const reindex = (layer: Slot[]) => layer.forEach((s, i) => index.set(s.id, i / Math.max(1, layer.length - 1)));
  layers.forEach(reindex);
  for (let pass = 0; pass < 8; pass++) {
    const forward = pass % 2 === 0;
    const near = forward ? up : down;
    (forward ? layers : [...layers].reverse()).forEach((layer) => {
      const mean = new Map(layer.map((s) => [s.id, average((near.get(s.id) || []).map((n) => index.get(n)!), index.get(s.id)!)]));
      layer.sort((a, b) => mean.get(a.id)! - mean.get(b.id)!);
      reindex(layer);
    });
  }
}

// Vertical positions: close to the neighbours, in order, without overlaps.
function place(layers: Slot[][], up: Map<string, string[]>, down: Map<string, string[]>) {
  const size = (s: Slot) => (s.lane ? LANE_H : NODE_H);
  const gap = (s: Slot, next?: Slot) => (s.lane && next?.lane ? LANE_GAP : ROW_GAP);
  const slots = new Map<string, Slot>();
  layers.forEach((layer) => {
    let y = 0;
    layer.forEach((s, i) => {
      s.y = y;
      y += size(s) + gap(s, layer[i + 1]);
      slots.set(s.id, s);
    });
  });
  const center = (s: Slot) => s.y + size(s) / 2;
  for (let pass = 0; pass < 6; pass++) {
    const near = pass % 2 === 0 ? up : down;
    (pass % 2 === 0 ? layers : [...layers].reverse()).forEach((layer) => {
      const want = layer.map((s) => average((near.get(s.id) || []).map((n) => center(slots.get(n)!)), center(s)) - size(s) / 2);
      let y = -Infinity;
      layer.forEach((s, i) => {
        s.y = Math.max(want[i], y);
        y = s.y + size(s) + gap(s, layer[i + 1]);
      });
      // Pushing down moved the layer off its neighbours: move it back as a whole.
      const shift = average(layer.map((s, i) => want[i] - s.y), 0);
      layer.forEach((s) => (s.y += shift));
    });
  }
  const top = Math.min(...[...slots.values()].map((s) => s.y));
  slots.forEach((s) => (s.y += PAD - top));
}

const average = (v: number[], otherwise: number) => (v.length === 0 ? otherwise : v.reduce((a, b) => a + b, 0) / v.length);
