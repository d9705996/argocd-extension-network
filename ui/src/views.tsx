import * as React from 'react';
import { AccessView, PoliciesView } from './access';
import { AccessSource, ClusterGroup, Loadable, appAccess, appLink, clusterAccess, linkKey, useAppMap, useClusterMap, useClusters, useLoad } from './api';
import { NetworkMap, STATE_LABEL, Selection, StateMark } from './map';
import { CNI_NAME, Filter, Graph, MapEdge, STATES, State, buildGraph, bytes, compact, endpointLabel, filterLinks, isStaged, isSystem, noReply, nodeId, policyLabel, portLabel, split, worst } from './model';
import { Styles } from './styles';
import { AccessResponse, Application, CNI, Endpoint, Link, Pair } from './types';

const WINDOWS = ['5m', '15m', '1h', '6h', '24h'];
type View = 'map' | 'matrix' | 'table' | 'access' | 'policies';
// Above this many boxes the map is a tangle: start with the matrix.
const MAP_NODES = 25;

const CLUSTER_KEY = 'calico-extension-cluster';

// Left navigation page: a whole cluster, or what the user may see of it.
export function ClusterPage() {
  const [window, setWindow] = React.useState('1h');
  const clusters = useClusters();
  const [chosen, choose] = React.useState(() => sessionStorage.getItem(CLUSTER_KEY) || '');
  const cluster = clusters.data?.find((c) => c.key === chosen) || clusters.data?.[0];
  const map = useClusterMap(cluster, window);
  const state = cluster ? map : clusters;
  const d = map.data;
  const notes = d
    ? [
        ...(d.complete ? [] : ['You see the traffic of your applications’ namespaces. The whole cluster needs "extensions, invoke, calico-cluster".']),
        ...d.notes,
      ]
    : [];
  return (
    <Explorer
      title='Network'
      state={state}
      cni={d?.cni}
      links={d?.links}
      start={d?.start}
      since={d?.since}
      until={d?.until}
      truncated={d?.truncated}
      notes={notes}
      apps={d?.apps}
      access={d && cluster && clusterAccess(d, cluster.key)}
      clusters={clusters.data}
      cluster={cluster}
      onCluster={(key) => {
        sessionStorage.setItem(CLUSTER_KEY, key);
        choose(key);
      }}
      complete={d?.complete}
      window={window}
      onWindow={setWindow}
    />
  );
}

// Application view and status panel flyout: the application's namespace.
export function AppPage({ application }: { application: Application }) {
  const [window, setWindow] = React.useState('1h');
  const state = useAppMap(application, window);
  return (
    <Explorer
      title={`Network · ${application.spec.destination?.namespace || application.metadata.name}${state.data && state.data.cluster !== 'in-cluster' ? ` on ${state.data.cluster}` : ''}`}
      state={state}
      cni={state.data?.cni}
      links={state.data?.links}
      start={state.data?.start}
      since={state.data?.since}
      until={state.data?.until}
      truncated={state.data?.truncated}
      access={appAccess(application)}
      focus={state.data?.namespace}
      window={window}
      onWindow={setWindow}
    />
  );
}

function Explorer(props: {
  title: string;
  state: Pick<Loadable<unknown>, 'loading' | 'error' | 'updatedAt' | 'reload'>;
  cni?: CNI;
  links?: Link[];
  start?: string;
  since?: string;
  until?: string;
  truncated?: boolean;
  access?: AccessSource;
  complete?: boolean; // the whole cluster
  clusters?: ClusterGroup[];
  cluster?: ClusterGroup;
  onCluster?: (key: string) => void;
  notes?: string[];
  apps?: Application[];
  focus?: string;
  window: string;
  onWindow: (w: string) => void;
}) {
  const { state, links, focus } = props;
  const [chosen, setView] = React.useState<View>();
  const [filter, setFilter] = React.useState<Filter>({ state: 'all', search: '', system: false });
  const [selection, setSelection] = React.useState<Selection>();

  // What was selected in one cluster means nothing in the next.
  const clusterKey = props.cluster?.key;
  React.useEffect(() => {
    setFilter((f) => ({ ...f, only: undefined }));
    setSelection(undefined);
  }, [clusterKey]);

  // Counts ignore the state filter, which they are the buttons of.
  const inScope = React.useMemo(() => filterLinks(links || [], { ...filter, state: 'all' }), [links, filter]);
  const shown = React.useMemo(() => filterLinks(inScope, { ...filter, system: true, search: '' }), [inScope, filter]);
  const graph = React.useMemo(() => buildGraph(shown, filter.state), [shown, filter.state]);
  const [showOpen, setShowOpen] = React.useState(false);
  const crowded = graph.nodes.length > MAP_NODES;
  const view = chosen || (crowded ? 'matrix' : 'map');
  const comparing = view === 'access' || view === 'policies';
  const access = useAccess(props.access, props.window, comparing || (view === 'matrix' && showOpen));
  const late = lateness(props.start, props.since);
  const count = (s: State) => inScope.filter((l) => split(l)[s] > 0).length;
  const focusOn = (id: string) => {
    setFilter({ ...filter, only: id });
    setSelection({ node: id });
    setView('map');
  };
  const hidden = (links || []).length - filterLinks(links || [], { state: 'all', search: '', system: false }).length;

  // A refresh or a filter can remove what is selected.
  const edge = selection && 'edge' in selection ? graph.edges.find((e) => e.id === selection.edge) : undefined;
  const node = selection && 'node' in selection ? graph.nodes.find((n) => n.id === selection.node) : undefined;
  const internet = new Set(inScope.filter((l) => l.to.type === 'public' && l.allowed > 0 && l.from.namespace).map((l) => l.from.namespace));

  return (
    <div className='cal'>
      <Styles />
      <div className='cal-head'>
        <h3>
          <i className='fa fa-project-diagram' /> {props.title}
        </h3>
        {(props.clusters || []).length > 1 && (
          <label className='cal-cluster'>
            <span className='cal-muted'>Cluster</span>
            <select value={clusterKey} onChange={(e) => props.onCluster?.(e.target.value)}>
              {props.clusters!.map((c) => (
                <option key={c.key} value={c.key}>
                  {c.name}
                </option>
              ))}
            </select>
          </label>
        )}
        <span className='cal-muted'>Traffic{props.cni ? ` seen by ${CNI_NAME[props.cni]}` : ''}, last {props.window}</span>
        <span style={{ flex: 1 }} />
        {state.updatedAt && <span className='cal-muted'>updated {state.updatedAt.toLocaleTimeString()}</span>}
        <button className='cal-btn' onClick={state.reload} disabled={state.loading} title='Reload now' aria-label='Reload now'>
          <i className={`fa fa-redo ${state.loading ? 'fa-spin' : ''}`} />
        </button>
      </div>

      <div className='cal-toolbar'>
        <Seg value={view} options={[['map', 'Map'], ['matrix', 'Matrix'], ['table', 'Connections'], ['access', 'Access'], ['policies', 'Policies']]} onChange={(v) => setView(v as View)} />
        <Seg value={props.window} options={WINDOWS.map((w) => [w, w])} onChange={props.onWindow} />
        {!comparing && <div className='cal-chips'>
          {(['all', ...STATES] as const).map((s) => (
            <button
              key={s}
              className={`cal-chip${filter.state === s ? ' cal-chip--on' : ''}`}
              aria-pressed={filter.state === s}
              title={s === 'staged' ? 'By a staged policy once it is enforced, by a policy that is newer than the connection, or without Cilium’s audit mode' : undefined}
              onClick={() => setFilter({ ...filter, state: s })}>
              {s !== 'all' && <StateMark state={s} />}
              {s === 'all' ? 'All' : s === 'staged' ? 'Would be denied' : STATE_LABEL[s]} <b>{s === 'all' ? inScope.length : count(s)}</b>
            </button>
          ))}
        </div>}
        <input
          className='cal-input'
          placeholder='Namespace, workload, port or policy'
          aria-label='Search'
          value={filter.search}
          onChange={(e) => setFilter({ ...filter, search: e.target.value })}
        />
        {filter.only && !comparing && (
          <button className='cal-chip cal-chip--on' onClick={() => setFilter({ ...filter, only: undefined })} title='Show everything again'>
            Only {filter.only.replace(/^ns:/, '').replace(/:(from|to)$/, '')} <i className='fa fa-times' />
          </button>
        )}
        <label className='cal-switch' title='Traffic of kube-*, calico-*, tigera-*, gke-managed-* and cilium-* namespaces, of the nodes and to the Kubernetes API. Denied traffic is always shown.'>
          <input type='checkbox' checked={filter.system} onChange={(e) => setFilter({ ...filter, system: e.target.checked })} /> System traffic
          {!comparing && !filter.system && hidden > 0 ? ` (${hidden} hidden)` : ''}
        </label>
        {view === 'matrix' && props.complete && (
          <label className='cal-switch' title='Pairs of namespaces where policies permit connections that nobody made'>
            <input type='checkbox' checked={showOpen} onChange={(e) => setShowOpen(e.target.checked)} /> Permitted but unused
          </label>
        )}
      </div>

      {state.error && <div className='cal-error'>{state.error.message}</div>}
      {(props.notes || []).map((n) => (
        <div className='cal-notice' key={n}>
          <i className='fa fa-info-circle' /> {n}
        </div>
      ))}
      {props.truncated && (
        <div className='cal-notice'>
          <i className='fa fa-exclamation-triangle' /> More traffic exists than is shown here. Choose a shorter window.
        </div>
      )}

      {props.until && (
        <div className='cal-notice'>
          <i className='fa fa-exclamation-triangle' /> Hubble Relay can’t be reached. Traffic after {new Date(props.until).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })} is missing.
        </div>
      )}
      {late && (
        <div className='cal-notice'>
          <i className='fa fa-info-circle' /> There is no traffic from before {late}.{' '}
          {props.cni === 'cilium' || props.cni === 'gke-dataplane-v2'
            ? 'Hubble keeps no history, so it is collected from when the extension first looked at this cluster'
            : 'Calico keeps it in memory, so it starts over when Goldmane restarts'}
          {comparing && ': “never used” means since then'}.
        </div>
      )}
      {comparing && !late && props.window !== '24h' && (
        <div className='cal-notice'>
          <i className='fa fa-info-circle' /> “Never used” means in the last {props.window}.{' '}
          <button className='cal-name cal-link' onClick={() => props.onWindow('24h')}>
            Use 24 hours
          </button>{' '}
          before you act on it.
        </div>
      )}
      {showOpen && view === 'matrix' && access.error && <div className='cal-error'>{access.error.message}</div>}

      {comparing && props.access ? (
        React.createElement(view === 'access' ? AccessView : PoliciesView, {
          state: access,
          source: props.access,
          window: props.window,
          search: filter.search,
          system: filter.system,
        })
      ) : !links ? (
        state.loading && <div className='cal-card cal-empty'>Reading flow logs…</div>
      ) : shown.length === 0 ? (
        <div className='cal-card cal-empty'>
          {links.length === 0
            ? `No traffic in the last ${props.window}. New traffic takes up to a minute to appear.`
            : 'No traffic matches these filters.'}
        </div>
      ) : (
        <>
          {crowded && view !== 'table' && (
            <div className='cal-notice'>
              <i className='fa fa-info-circle' /> {graph.nodes.length} namespaces and destinations.{' '}
              {view === 'matrix' ? 'Select a name to see its map.' : 'The matrix is easier to read; or select a namespace and show only its traffic.'}
            </div>
          )}
          {view === 'map' && (
            <>
              <div className='cal-card'>
                <NetworkMap graph={graph} selection={edge || node ? selection : undefined} onSelect={setSelection} focus={focus} />
                <div className='cal-legend'>
                  {STATES.slice()
                    .reverse()
                    .map((s) => (
                      <span key={s}>
                        <svg width='28' height='8' aria-hidden='true'>
                          <line x1='0' x2='28' y1='4' y2='4' strokeWidth='2' className={`cal-line--${s}`} />
                        </svg>
                        {STATE_LABEL[s]}
                      </span>
                    ))}
                  <span>
                    <i className='fa fa-lock-open' /> no ingress policy on some pods
                  </span>
                  <span style={{ flex: 1 }} />
                  <span>
                    {internet.size} namespace{internet.size === 1 ? '' : 's'} reach{internet.size === 1 ? 'es' : ''} the internet
                  </span>
                </div>
              </div>
              {edge && (
                <Detail title={`${name(graph, edge.from)} → ${name(graph, edge.to)}`} onClose={() => setSelection(undefined)}>
                  <LinkTable links={edge.links} />
                </Detail>
              )}
              {node && (
                <Detail
                  title={node.label}
                  onClose={() => setSelection(undefined)}
                  extra={[
                    ...(filter.only === node.id
                      ? []
                      : [
                          <button key='only' className='cal-btn' onClick={() => focusOn(node.id)}>
                            Show only this
                          </button>,
                        ]),
                    ...(props.apps || [])
                    .filter((a) => node.namespace && a.spec.destination?.namespace === node.namespace)
                    .map((a) => (
                      <a key={a.metadata.name} className='cal-link' href={appLink(a)}>
                        <i className='fa fa-layer-group' /> {a.metadata.name}
                      </a>
                    )),
                  ]}>
                  <LinkTable links={shown.filter((l) => nodeId(l.from, 'from') === node.id || nodeId(l.to, 'to') === node.id)} />
                </Detail>
              )}
              {!edge && !node && <p className='cal-muted'>Select a namespace or an arrow to see its workloads and policies.</p>}
            </>
          )}
          {view === 'matrix' && (
            <Matrix
              graph={graph}
              open={showOpen ? openPairs(access.data?.pairs, filter) : []}
              onFocus={focusOn}
              label={(id) => name(graph, id)}
              onSelect={(id) => {
                setSelection({ edge: id });
                setView('map');
              }}
            />
          )}
          {view === 'table' && (
            <div className='cal-card cal-scroll'>
              <LinkTable links={shown} />
            </div>
          )}
        </>
      )}
    </div>
  );
}

// Asks only while a view needs it.
function useAccess(source: AccessSource | undefined, window: string, wanted: boolean): Loadable<AccessResponse> {
  const on = wanted && !!source;
  return useLoad(on ? `${source!.key}|${window}` : '', () => (on ? source!.load(window) : Promise.resolve(undefined as any)));
}

// When the data starts, if that is well after the window does.
function lateness(start?: string, since?: string): string | undefined {
  if (!start || !since) return undefined;
  const from = new Date(since);
  if (from.getTime() - new Date(start).getTime() < 10 * 60_000) return undefined;
  return from.toDateString() === new Date().toDateString() ? from.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : from.toLocaleString();
}

// Pairs of namespaces with permitted connections that nobody made.
function openPairs(pairs: Pair[] | undefined, f: Filter): Pair[] {
  const q = f.search.trim().toLowerCase();
  return (pairs || []).filter(
    (p) =>
      p.allowed > 0 &&
      p.used === 0 &&
      (f.system || (!isSystem(p.from) && !isSystem(p.to))) &&
      (!q || p.from.includes(q) || p.to.includes(q)) &&
      (!f.only || f.only === `ns:${p.from}` || f.only === `ns:${p.to}`),
  );
}

const name = (g: { nodes: Array<{ id: string; label: string }> }, id: string) => g.nodes.find((n) => n.id === id)?.label || id.replace(/^ns:/, '');

export function Seg({ value, options, onChange }: { value: string; options: string[][]; onChange: (v: string) => void }) {
  return (
    <div className='cal-seg'>
      {options.map(([v, label]) => (
        <button key={v} className={value === v ? 'cal-seg--on' : ''} aria-pressed={value === v} onClick={() => onChange(v)}>
          {label}
        </button>
      ))}
    </div>
  );
}

function Detail(props: { title: string; extra?: React.ReactNode; onClose: () => void; children: React.ReactNode }) {
  return (
    <div className='cal-card cal-detail'>
      <div className='cal-detail__head'>
        <h4>{props.title}</h4>
        {props.extra}
        <span style={{ flex: 1 }} />
        <button className='cal-btn' onClick={props.onClose} aria-label='Close'>
          <i className='fa fa-times' />
        </button>
      </div>
      <div className='cal-scroll'>{props.children}</div>
    </div>
  );
}

// Who reaches whom, for clusters where the map has too many arrows.
function Matrix(props: { graph: Graph; open: Pair[]; label: (id: string) => string; onSelect: (edge: string) => void; onFocus: (node: string) => void }) {
  const { label, onSelect, onFocus } = props;
  const { edges, nodes } = props.graph;
  // Traffic inside a namespace is on the diagonal.
  const inside = nodes.filter((n) => STATES.some((s) => n.internal[s] > 0));
  const sortIds = (ids: string[]) => [...new Set(ids)].sort((a, b) => Number(b.startsWith('ns:')) - Number(a.startsWith('ns:')) || label(a).localeCompare(label(b)));
  const rows = sortIds([...edges.map((e) => e.from), ...inside.map((n) => n.id), ...props.open.map((p) => `ns:${p.from}`)]);
  const cols = sortIds([...edges.map((e) => e.to), ...inside.map((n) => n.id), ...props.open.map((p) => `ns:${p.to}`)]);
  const open = new Map(props.open.map((p) => [`ns:${p.from}>ns:${p.to}`, p]));
  const internal = new Map(inside.map((n) => [n.id, n.internal]));
  const cells = new Map<string, MapEdge[]>();
  edges.forEach((e) => cells.set(`${e.from}>${e.to}`, [...(cells.get(`${e.from}>${e.to}`) || []), e]));
  return (
    <div className='cal-card cal-scroll'>
      <table className='cal-table cal-matrix'>
        <thead>
          <tr>
            <th>from ↓ to →</th>
            {cols.map((c) => (
              <th key={c}>
                <button className='cal-name' onClick={() => onFocus(c)}>
                  {label(c)}
                </button>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r}>
              <th>
                <button className='cal-name' onClick={() => onFocus(r)}>
                  {label(r)}
                </button>
              </th>
              {cols.map((c) => (
                <td key={c}>
                  {r === c &&
                    STATES.filter((s) => (internal.get(r)?.[s] || 0) > 0).map((s) => (
                      <button key={s} className={`cal-cell cal-cell--${s}`} title={`Inside ${label(r)}: ${STATE_LABEL[s]}`} onClick={() => onFocus(r)}>
                        <StateMark state={s} /> {compact(internal.get(r)![s])}
                      </button>
                    ))}
                  {STATES.map((s) => (cells.get(`${r}>${c}`) || []).find((e) => e.state === s))
                    .filter((e): e is MapEdge => !!e)
                    .map((e) => (
                      <button
                        key={e.id}
                        className={`cal-cell cal-cell--${e.state}`}
                        title={`${label(r)} → ${label(c)}: ${STATE_LABEL[e.state]}, ${e.connections} connections, port ${e.ports.join(', ')}`}
                        onClick={() => onSelect(e.id)}>
                        <StateMark state={e.state} /> {compact(e.connections)}
                      </button>
                    ))}
                  {open.has(`${r}>${c}`) && <OpenCell pair={open.get(`${r}>${c}`)!} />}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const OpenCell = ({ pair: p }: { pair: Pair }) => (
  <span className='cal-cell cal-cell--open' title={`${p.from} → ${p.to}: nobody connected, but policies permit ${p.allowed} of ${p.total} combinations of workload and port`}>
    <i className='fa fa-lock-open' /> {p.allowed === p.total ? 'open' : 'partly'}
  </span>
);

const PAGE = 200;

export function LinkTable({ links }: { links: Link[] }) {
  const [limit, setLimit] = React.useState(PAGE);
  // Problems first, then by traffic (the backend's order).
  // Only Calico counts bytes.
  const data = links.some((l) => l.bytesSent + l.bytesRecv > 0);
  const sorted = React.useMemo(() => [...links].sort((a, b) => STATES.indexOf(worst(a)) - STATES.indexOf(worst(b))), [links]);
  return (
    <>
      <table className='cal-table'>
        <thead>
          <tr>
            <th>Result</th>
            <th>From</th>
            <th>To</th>
            <th>Port</th>
            <th className='cal-right'>Connections</th>
            {data && <th className='cal-right'>Data</th>}
            <th>Decided by</th>
          </tr>
        </thead>
        <tbody>
          {sorted.slice(0, limit).map((l) => (
            <tr key={linkKey(l)}>
              <td>
                {STATES.filter((s) => split(l)[s] > 0).map((s) => (
                  <div key={s} className='cal-nowrap'>
                    <StateMark state={s} /> {s === 'denied' ? `Denied at ${(l.deniedAt || []).join(', ')}` : s === 'staged' ? 'Would be denied' : 'Allowed'}
                  </div>
                ))}
              </td>
              <td>
                <End e={l.from} />
              </td>
              <td>
                <End e={l.to} />
                {l.service && <div className='cal-muted'>via service {l.service}</div>}
                {(l.domains || []).map((d) => (
                  <div key={d} className='cal-muted'>
                    {d}
                  </div>
                ))}
                {l.domains && l.unnamed && <div className='cal-muted'>and addresses without a name</div>}
              </td>
              <td className='cal-nowrap'>{portLabel(l)}</td>
              <td className='cal-right' title={`${l.allowed} allowed, ${l.denied} denied`}>
                {compact(l.allowed + l.denied)}
              </td>
              {data && <td className='cal-right cal-nowrap'>{l.allowed > 0 ? bytes(l.bytesSent + l.bytesRecv) : '—'}</td>}
              <td>
                <Decision link={l} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {sorted.length > limit && (
        <button className='cal-btn cal-more' onClick={() => setLimit(limit + PAGE)}>
          Show more ({sorted.length - limit} left)
        </button>
      )}
    </>
  );
}

function End({ e }: { e: Endpoint }) {
  return (
    <>
      <div>{endpointLabel(e)}</div>
      {e.namespace && <div className='cal-muted'>{e.namespace}</div>}
    </>
  );
}

function Decision({ link: l }: { link: Link }) {
  return (
    <div className='cal-decision'>
      {l.policies.map((p, i) => (
        <div key={i}>
          <span className='cal-muted'>{p.direction}</span> {policyLabel(p)}
          {p.implicit && <span className='cal-muted'> (no rule allows it)</span>}
        </div>
      ))}
      {(l.staged || []).map((p, i) => (
        <div key={`s${i}`}>
          <StateMark state='staged' /> {p.direction} {policyLabel(p)} {isStaged(p) ? 'would deny it' : p.action === 'audit' ? 'denies it, but audit mode lets it through' : 'denies new connections; these are older than the policy'}
          {p.implicit && <span className='cal-muted'> (no rule allows it)</span>}
        </div>
      ))}
      {noReply(l) && (
        <div>
          <i className='fa fa-question-circle' /> Allowed, but no reply: the Service may have no ready pods, or something else on the way drops it
        </div>
      )}
      {(l.open || []).map((d) => (
        <div key={d} className='cal-muted'>
          {d}: no policy applies
        </div>
      ))}
    </div>
  );
}
