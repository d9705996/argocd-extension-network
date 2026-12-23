import { CNI, Endpoint, Link, Policy } from './types';

export const CNI_NAME: Record<CNI, string> = { calico: 'Calico', cilium: 'Cilium', 'gke-dataplane-v2': 'GKE Dataplane V2' };

// What happened to the traffic. One pair of namespaces can have all three.
export type State = 'allowed' | 'staged' | 'denied';
export const STATES: State[] = ['denied', 'staged', 'allowed'];

export type NodeKind = 'namespace' | 'public' | 'private' | 'host' | 'networkset' | 'kubeapi';

export interface MapNode {
  id: string;
  kind: NodeKind;
  label: string;
  namespace?: string;
  workloads: string[];
  internal: Record<State, number>; // connections inside the namespace
  // Some pod accepted traffic without any network policy applying to it.
  openIngress: boolean;
}

export interface MapEdge {
  id: string;
  from: string;
  to: string;
  state: State;
  connections: number;
  bytes: number;
  ports: string[];
  links: Link[];
}

export interface Graph {
  nodes: MapNode[];
  edges: MapEdge[];
}

// Namespaces of Kubernetes, Calico and Cilium themselves.
const SYSTEM = /^(kube-.*|calico-.*|tigera-.*|gke-managed-.*|cilium(-.*)?)$/;
export const isSystem = (ns?: string) => !!ns && SYSTEM.test(ns);

const EXTERNAL_LABEL: Record<string, string> = { public: 'Internet', private: 'Private network', host: 'Cluster nodes', kubeapi: 'Kubernetes API' };

// A namespace is one node. Whatever is outside is split into a source and a
// destination node, so that traffic always reads from left to right.
export function nodeId(e: Endpoint, side: 'from' | 'to'): string {
  if (e.type === 'workload') return `ns:${e.namespace}`;
  if (e.type === 'networkset') return `set:${e.namespace || ''}/${e.name}:${side}`;
  return `${e.type}:${side}`;
}

function makeNode(e: Endpoint, id: string): MapNode {
  const base = { id, workloads: [], internal: { denied: 0, staged: 0, allowed: 0 }, openIngress: false };
  if (e.type === 'workload') return { ...base, kind: 'namespace', label: e.namespace || '', namespace: e.namespace };
  if (e.type === 'networkset') return { ...base, kind: 'networkset', label: e.name || 'network set' };
  return { ...base, kind: e.type, label: EXTERNAL_LABEL[e.type] };
}

export function endpointLabel(e: Endpoint): string {
  if (e.type === 'workload') return e.name || '';
  if (e.type === 'networkset') return `${e.name} (network set)`;
  return EXTERNAL_LABEL[e.type];
}

// The connections of a link in each state.
export function split(l: Link): Record<State, number> {
  return { denied: l.denied, staged: l.wouldDeny, allowed: Math.max(0, l.allowed - l.wouldDeny) };
}

export function worst(l: Link): State {
  return l.denied > 0 ? 'denied' : l.wouldDeny > 0 ? 'staged' : 'allowed';
}

// Allowed by every policy, yet nothing came back: typically a Service without
// ready pods, or a firewall on the way.
export const noReply = (l: Link) => !!l.noReply;

export interface Filter {
  state: 'all' | State;
  search: string;
  system: boolean; // show system namespaces and cluster nodes
  only?: string; // a node id: only its traffic
}

// Denied traffic is never hidden as "system": a blocked DNS lookup is exactly
// what someone opens this page for.
export function filterLinks(links: Link[], f: Filter): Link[] {
  const q = f.search.trim().toLowerCase();
  return links.filter((l) => {
    const noise = isSystem(l.from.namespace) || isSystem(l.to.namespace) || l.from.type === 'host' || l.to.type === 'host' || l.to.type === 'kubeapi';
    if (f.only && nodeId(l.from, 'from') !== f.only && nodeId(l.to, 'to') !== f.only) return false;
    if (!f.system && noise && l.denied === 0) return false;
    if (f.state !== 'all' && split(l)[f.state] === 0) return false;
    if (!q) return true;
    const policies = [...l.policies, ...(l.staged || [])].map((p) => p.name);
    return [l.from.namespace, endpointLabel(l.from), l.to.namespace, endpointLabel(l.to), l.service, String(l.port), ...(l.domains || []), ...policies].some((v) =>
      (v || '').toLowerCase().includes(q),
    );
  });
}

export function buildGraph(links: Link[], only: 'all' | State = 'all'): Graph {
  const nodes = new Map<string, MapNode>();
  const edges = new Map<string, MapEdge>();
  const node = (e: Endpoint, side: 'from' | 'to') => {
    const id = nodeId(e, side);
    let n = nodes.get(id);
    if (!n) nodes.set(id, (n = makeNode(e, id)));
    if (e.type === 'workload' && e.name && !n.workloads.includes(e.name)) n.workloads.push(e.name);
    return n;
  };
  for (const l of links) {
    const from = node(l.from, 'from');
    const to = node(l.to, 'to');
    if ((l.open || []).includes('ingress')) to.openIngress = true;
    const counts = split(l);
    for (const state of STATES) {
      const n = counts[state];
      if (n === 0 || (only !== 'all' && only !== state)) continue;
      // Traffic inside a namespace has no arrow: it is a number on the node.
      if (from === to) {
        from.internal[state] += n;
        continue;
      }
      const id = `${from.id}>${to.id}|${state}`;
      let e = edges.get(id);
      if (!e) edges.set(id, (e = { id, from: from.id, to: to.id, state, connections: 0, bytes: 0, ports: [], links: [] }));
      e.connections += n;
      if (state !== 'denied') e.bytes += l.bytesSent + l.bytesRecv;
      const port = portLabel(l);
      if (!e.ports.includes(port)) e.ports.push(port);
      e.links.push(l);
    }
  }
  return {
    nodes: [...nodes.values()].sort((a, b) => a.id.localeCompare(b.id)),
    edges: [...edges.values()].sort((a, b) => a.id.localeCompare(b.id)),
  };
}

export function portLabel(l: Link): string {
  if (!l.port) return l.proto;
  return l.proto === 'TCP' ? String(l.port) : `${l.port}/${l.proto.toLowerCase()}`;
}

const KIND: Record<string, string> = {
  CalicoNetworkPolicy: 'Calico NetworkPolicy',
};

// Otherwise an enforced policy that is newer than the connection.
export const isStaged = (p: Policy) => p.kind.startsWith('Staged');

export function policyLabel(p: Policy): string {
  const name = p.namespace ? `${p.namespace}/${p.name}` : p.name;
  return `${KIND[p.kind] || p.kind} ${name || `(end of tier ${p.tier})`}`;
}

// "web-5c767686d-" -> "web", as the backend names workloads.
export function workloadOfPod(generateName?: string, name?: string): string {
  if (!generateName) return name || '';
  const base = generateName.replace(/-$/, '');
  if (/-\d{8,10}$/.test(base)) return base.replace(/-\d{8,10}$/, ''); // a CronJob's
  return base.replace(/-[bcdfghjklmnpqrstvwxz2456789]{6,10}$/, '');
}

export function compact(n: number): string {
  if (n < 1000) return String(n);
  if (n < 1e6) return `${+(n / 1e3).toFixed(n < 1e4 ? 1 : 0)}k`;
  return `${+(n / 1e6).toFixed(1)}M`;
}

export function bytes(n: number): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${i === 0 || n >= 100 ? Math.round(n) : n.toFixed(1)} ${units[i]}`;
}
