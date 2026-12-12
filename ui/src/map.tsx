import * as React from 'react';
import { NODE_H, NODE_W, Point, layout, pairKey } from './layout';
import { Graph, MapEdge, MapNode, STATES, State, bytes, compact } from './model';

export type Selection = { node: string } | { edge: string } | undefined;

const LANE = 15; // distance between parallel edges of one pair
const ICON: Record<MapNode['kind'], string> = {
  namespace: 'fa-cube',
  public: 'fa-globe',
  private: 'fa-building',
  host: 'fa-server',
  networkset: 'fa-list',
  kubeapi: 'fa-cogs',
};
export const STATE_LABEL: Record<State, string> = {
  allowed: 'Allowed',
  staged: 'Allowed now, would be denied',
  denied: 'Denied',
};

// Network map: one box per namespace, one arrow per pair and state. The state
// is in the line's color, its dashes and the mark in its middle.
export function NetworkMap(props: { graph: Graph; selection: Selection; onSelect: (s: Selection) => void; focus?: string }) {
  const { graph, selection, onSelect, focus } = props;
  const l = React.useMemo(() => layout(graph), [graph]);
  const [hover, setHover] = React.useState<{ edge?: string; node?: string; x: number; y: number }>();
  const box = React.useRef<HTMLDivElement>(null);
  const width = useWidth(box);
  // Shrink to fit, but stay readable: below 60% the map scrolls instead.
  const scale = width ? Math.max(0.6, Math.min(1, width / l.width)) : 1;

  const edges = React.useMemo(() => routeEdges(graph, l), [graph, l]);
  const activeNode = hover?.node || (selection && 'node' in selection ? selection.node : undefined);
  const activeEdge = hover?.edge || (selection && 'edge' in selection ? selection.edge : undefined);
  const lit = (e: MapEdge) => (activeEdge ? e.id === activeEdge : activeNode ? e.from === activeNode || e.to === activeNode : true);
  const litNode = (n: MapNode) =>
    activeEdge
      ? graph.edges.some((e) => e.id === activeEdge && (e.from === n.id || e.to === n.id))
      : activeNode
      ? n.id === activeNode || graph.edges.some((e) => lit(e) && (e.from === n.id || e.to === n.id))
      : true;
  const at = (ev: React.MouseEvent) => {
    const r = box.current!.getBoundingClientRect();
    return { x: ev.clientX - r.left, y: ev.clientY - r.top };
  };
  const label = new Map(graph.nodes.map((n) => [n.id, n.label]));
  const hovered = hover?.edge ? graph.edges.find((e) => e.id === hover.edge) : undefined;

  return (
    <div className='cal-map' ref={box} onMouseLeave={() => setHover(undefined)}>
      <div className='cal-map__scroll'>
        <svg
          width={l.width * scale}
          height={l.height * scale}
          viewBox={`0 0 ${l.width} ${l.height}`}
          role='group'
          aria-label='Network map of namespaces'
          onClick={() => onSelect(undefined)}>
          <defs>
            {(['allowed', 'staged', 'denied'] as State[]).map((s) => (
              <marker key={s} id={`cal-arrow-${s}`} viewBox='0 0 10 10' refX='9' refY='5' markerWidth='9' markerHeight='9' markerUnits='userSpaceOnUse' orient='auto'>
                <path d='M0 0 L10 5 L0 10 z' className={`cal-fill--${s}`} />
              </marker>
            ))}
          </defs>
          {edges.map(({ edge: e, path, mid }) => (
            <g
              key={e.id}
              className={`cal-edge${lit(e) ? '' : ' cal-dim'}`}
              tabIndex={0}
              role='button'
              aria-label={`${label.get(e.from)} to ${label.get(e.to)}: ${STATE_LABEL[e.state]}, ${e.connections} connections, port ${e.ports.join(', ')}`}
              onKeyDown={(ev) => ev.key === 'Enter' && onSelect({ edge: e.id })}
              onClick={(ev) => {
                ev.stopPropagation();
                onSelect({ edge: e.id });
              }}
              onMouseMove={(ev) => setHover({ edge: e.id, ...at(ev) })}
              onMouseLeave={() => setHover(undefined)}>
              <path d={path} className='cal-edge__hit' />
              <path
                d={path}
                className={`cal-edge__line cal-line--${e.state}`}
                strokeWidth={1.5 + Math.min(3, Math.log10(e.connections + 1))}
                markerEnd={`url(#cal-arrow-${e.state})`}
              />
              <EdgeLabel at={mid} edge={e} />
            </g>
          ))}
          {graph.nodes.map((n) => {
            const p = l.nodes.get(n.id)!;
            const on = selection && 'node' in selection && selection.node === n.id;
            return (
              <g
                key={n.id}
                transform={`translate(${p.x},${p.y})`}
                className={`cal-node cal-node--${n.kind}${on || (focus && n.namespace === focus) ? ' cal-node--on' : ''}${litNode(n) ? '' : ' cal-dim'}`}
                tabIndex={0}
                role='button'
                aria-label={`${n.label}, ${subtitle(n)}${n.internal.denied > 0 ? `, ${n.internal.denied} connections denied inside` : ''}`}
                onKeyDown={(ev) => ev.key === 'Enter' && onSelect({ node: n.id })}
                onClick={(ev) => {
                  ev.stopPropagation();
                  onSelect({ node: n.id });
                }}
                onMouseEnter={(ev) => setHover({ node: n.id, ...at(ev) })}
                onMouseLeave={() => setHover(undefined)}>
                <title>{n.workloads.length ? `${n.label}: ${n.workloads.join(', ')}` : n.label}</title>
                <rect width={NODE_W} height={NODE_H} rx={8} />
                <foreignObject width={NODE_W} height={NODE_H}>
                  <div className='cal-node__body'>
                    <i className={`fa ${ICON[n.kind]}`} />
                    <div className='cal-node__text'>
                      <div className='cal-node__name'>{n.label}</div>
                      <div className='cal-node__sub'>
                        {n.internal.denied > 0 || n.internal.staged > 0 ? (
                          <>
                            <StateMark state={n.internal.denied > 0 ? 'denied' : 'staged'} /> {compact(n.internal.denied || n.internal.staged)} inside
                          </>
                        ) : (
                          subtitle(n)
                        )}
                      </div>
                    </div>
                    {n.openIngress && n.kind === 'namespace' && (
                      <i className='fa fa-lock-open cal-node__open' title='Some pods here accept traffic from anywhere: no ingress policy applies to them' />
                    )}
                  </div>
                </foreignObject>
              </g>
            );
          })}
        </svg>
      </div>
      {hovered && hover && (
        <div className='cal-tip' style={{ left: Math.min(hover.x + 14, Math.max(0, (width || 600) - 250)), top: hover.y + 14 }}>
          <strong>
            {label.get(hovered.from)} → {label.get(hovered.to)}
          </strong>
          <div>
            <StateMark state={hovered.state} /> {STATE_LABEL[hovered.state]}
          </div>
          <div className='cal-muted'>
            {compact(hovered.connections)} connections
            {hovered.bytes > 0 && ` · ${bytes(hovered.bytes)}`} · port {hovered.ports.slice(0, 5).join(', ')}
            {hovered.ports.length > 5 && ` +${hovered.ports.length - 5}`}
          </div>
        </div>
      )}
    </div>
  );
}

const subtitle = (n: MapNode) =>
  n.kind === 'namespace' ? `${n.workloads.length} workload${n.workloads.length === 1 ? '' : 's'}` : n.id.endsWith(':from') ? 'incoming' : 'outgoing';

export function StateMark({ state }: { state: State }) {
  const icon = { allowed: 'fa-check', staged: 'fa-exclamation', denied: 'fa-times' }[state];
  return (
    <span className={`cal-mark cal-mark--${state}`} aria-hidden='true'>
      <i className={`fa ${icon}`} />
    </span>
  );
}

function labelOf(edge: MapEdge) {
  const text = edge.ports[0] + (edge.ports.length > 1 ? ` +${edge.ports.length - 1}` : '');
  const mark = edge.state === 'denied' ? '✕' : edge.state === 'staged' ? '!' : '';
  return { text, mark, w: text.length * 6.4 + (mark ? 24 : 10) };
}

function EdgeLabel({ at, edge }: { at: Point; edge: MapEdge }) {
  const { text, mark, w } = labelOf(edge);
  return (
    <g transform={`translate(${at.x - w / 2},${at.y - 8})`} className='cal-edge__label'>
      <rect width={w} height={16} rx={8} className={`cal-stroke--${edge.state}`} />
      {mark && (
        <text x={10} y={12} textAnchor='middle' className={`cal-edge__mark cal-fill--${edge.state}`}>
          {mark}
        </text>
      )}
      <text x={mark ? 18 + (w - 24) / 2 : w / 2} y={12} textAnchor='middle'>
        {text}
      </text>
    </g>
  );
}

interface Routed {
  edge: MapEdge;
  path: string;
  mid: Point;
}

// Parallel edges of a pair run side by side along the pair's route.
function routeEdges(graph: Graph, l: ReturnType<typeof layout>): Routed[] {
  const pairs = new Map<string, MapEdge[]>();
  graph.edges.forEach((e) => {
    const k = pairKey(e.from, e.to);
    pairs.set(k, [...(pairs.get(k) || []), e]);
  });
  // Spread the ends of a node's edges over its side, in the order of where
  // they go, so that arrows don't all meet in one point.
  const ports = new Map<string, Array<{ key: string; y: number }>>();
  const add = (side: string, key: string, y: number) => ports.set(side, [...(ports.get(side) || []), { key, y }]);
  pairs.forEach((_, key) => {
    const r = l.routes.get(key);
    if (!r) return;
    const to = other(key, r.from);
    add(`${r.from}|right`, key, r.points[0]?.y ?? l.nodes.get(to)!.y + NODE_H / 2);
    add(`${to}|left`, key, r.points[r.points.length - 1]?.y ?? l.nodes.get(r.from)!.y + NODE_H / 2);
  });
  const offset = (side: string, key: string) => {
    const list = (ports.get(side) || []).sort((a, b) => a.y - b.y || a.key.localeCompare(b.key));
    const i = list.findIndex((p) => p.key === key);
    return ((i + 1) / (list.length + 1)) * NODE_H;
  };

  const out: Array<Routed & { points: Point[] }> = [];
  pairs.forEach((edges, key) => {
    const r = l.routes.get(key);
    if (!r) return;
    const to = other(key, r.from);
    const a = l.nodes.get(r.from)!;
    const b = l.nodes.get(to)!;
    const line: Point[] = [
      { x: a.x + NODE_W, y: a.y + offset(`${r.from}|right`, key) },
      ...r.points,
      { x: b.x, y: b.y + offset(`${to}|left`, key) },
    ];
    edges.forEach((edge, i) => {
      const shift = (i - (edges.length - 1) / 2) * LANE;
      const points = line.map((p, j) => ({ x: p.x, y: clampEnd(p.y + shift, j, line.length, a, b) }));
      if (edge.from !== r.from) points.reverse();
      out.push({ edge, path: curve(points), points, mid: points[0] });
    });
  });
  placeLabels(out, l);
  // Draw what needs attention last, on top.
  return out.sort((a, b) => STATES.indexOf(b.edge.state) - STATES.indexOf(a.edge.state));
}

const other = (key: string, id: string) => {
  const [x, y] = key.split('~');
  return x === id ? y : x;
};

const clampEnd = (y: number, j: number, n: number, a: Point, b: Point) => {
  const box = j === 0 ? a : j === n - 1 ? b : undefined;
  return box ? Math.max(box.y + 6, Math.min(box.y + NODE_H - 6, y)) : y;
};

function curve(p: Point[]): string {
  let d = `M${p[0].x} ${p[0].y}`;
  for (let i = 1; i < p.length; i++) {
    const dx = (p[i].x - p[i - 1].x) / 2;
    d += ` C${p[i - 1].x + dx} ${p[i - 1].y} ${p[i].x - dx} ${p[i].y} ${p[i].x} ${p[i].y}`;
  }
  return d;
}

const SPOTS = [0.5, 0.4, 0.6, 0.3, 0.7, 0.2, 0.8, 0.15, 0.85];

// Each label goes to the first spot along its line where it covers neither a
// box nor another label. Denied and staged edges choose first.
function placeLabels(list: Array<Routed & { points: Point[] }>, l: ReturnType<typeof layout>) {
  const taken = [...l.nodes.values()].map((p) => ({ x: p.x, y: p.y, w: NODE_W, h: NODE_H }));
  [...list]
    .sort((a, b) => STATES.indexOf(a.edge.state) - STATES.indexOf(b.edge.state))
    .forEach((r) => {
      const w = labelOf(r.edge).w + 4;
      const box = (p: Point) => ({ x: p.x - w / 2, y: p.y - 10, w, h: 20 });
      const spots: Point[] = [];
      for (let i = 1; i < r.points.length; i++) SPOTS.forEach((t) => spots.push(along(r.points[i - 1], r.points[i], t)));
      const free = spots.find((p) => {
        const b = box(p);
        return !taken.some((o) => b.x < o.x + o.w && o.x < b.x + b.w && b.y < o.y + o.h && o.y < b.y + b.h);
      });
      r.mid = free || spots[0];
      taken.push(box(r.mid));
    });
}

// A point of the curve between two way points (see curve()).
function along(a: Point, b: Point, t: number): Point {
  const u = 1 - t;
  const mx = (a.x + b.x) / 2;
  return {
    x: u * u * u * a.x + 3 * u * u * t * mx + 3 * u * t * t * mx + t * t * t * b.x,
    y: (u * u * u + 3 * u * u * t) * a.y + (3 * u * t * t + t * t * t) * b.y,
  };
}

function useWidth(ref: React.RefObject<HTMLDivElement>): number {
  const [w, setW] = React.useState(0);
  React.useEffect(() => {
    if (!ref.current) return;
    const o = new ResizeObserver(([e]) => setW(e.contentRect.width));
    o.observe(ref.current);
    return () => o.disconnect();
  }, [ref]);
  return w;
}
