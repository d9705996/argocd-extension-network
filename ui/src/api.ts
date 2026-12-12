import * as React from 'react';
import { AccessResponse, Application, CNI, Link, MapResponse, Suggestion } from './types';

// Two proxy extensions: one application's namespace, and the whole cluster.
// Argo CD's RBAC decides who may invoke each.
const APP_EXTENSION = 'calico';
const CLUSTER_EXTENSION = 'calico-cluster';
const REFRESH_MS = 30_000;
const CONCURRENCY = 6;

export class ApiError extends Error {
  constructor(message: string, public status: number) {
    super(message);
  }
}

// Resolve against <base href> so Argo CD served under a sub path still works.
export function argoURL(path: string): URL {
  return new URL(path.replace(/^\//, ''), document.baseURI);
}

async function call<T>(url: URL, init: RequestInit = {}): Promise<T> {
  const res = await fetch(url.toString(), { credentials: 'same-origin', ...init });
  if (!res.ok) {
    let msg = '';
    const text = await res.text().catch(() => '');
    try {
      msg = JSON.parse(text).error || '';
    } catch {
      msg = text.trim(); // Argo CD's own errors are plain text
    }
    if (denied(res.status)) {
      msg = 'Permission denied. Your Argo CD role needs "extensions, invoke, calico" and access to the application.';
    }
    throw new ApiError(msg || `HTTP ${res.status}`, res.status);
  }
  return res.json();
}

const denied = (status: number) => status === 401 || status === 403;

function fetchFrom<T>(extension: string, app: Application, path: string, params: Record<string, string>): Promise<T> {
  const url = argoURL(`extensions/${extension}/api/v1/${path}`);
  Object.entries(params).forEach(([k, v]) => url.searchParams.set(k, v));
  return call<T>(url, {
    headers: {
      'Argocd-Application-Name': `${app.metadata.namespace || 'argocd'}:${app.metadata.name}`,
      'Argocd-Project-Name': app.spec.project || 'default',
    },
  });
}

const fetchMap = (extension: string, app: Application, window: string) => fetchFrom<MapResponse>(extension, app, 'map', { window });

export function appLink(app: Application): string {
  return argoURL(`applications/${app.metadata.namespace || 'argocd'}/${app.metadata.name}`).toString();
}

export interface Loadable<T> {
  data?: T;
  error?: Error;
  loading: boolean;
  updatedAt?: Date;
  reload: () => void;
}

// Loads whenever `key` changes and every REFRESH_MS while the tab is visible.
// The previous data stays during a refresh, but not when the key changes.
export function useLoad<T>(key: string, load: () => Promise<T>): Loadable<T> {
  const [state, setState] = React.useState<Omit<Loadable<T>, 'reload'> & { key: string }>({ key, loading: true });
  const [tick, setTick] = React.useState(0);
  React.useEffect(() => {
    let cancelled = false;
    let running = false;
    const run = () => {
      if (running) return;
      running = true;
      setState((s) => (s.key === key ? { ...s, loading: true } : { key, loading: true }));
      load()
        .then(
          (data) => !cancelled && setState({ key, data, loading: false, updatedAt: new Date() }),
          (error) => !cancelled && setState((s) => ({ ...s, key, error, loading: false })),
        )
        .finally(() => (running = false));
    };
    run();
    const timer = window.setInterval(() => !document.hidden && run(), REFRESH_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, tick]);
  const current = state.key === key ? state : { loading: true };
  return { ...current, reload: () => setTick((t) => t + 1) };
}

export const useAppMap = (app: Application, window: string): Loadable<MapResponse> =>
  useLoad(`${app.metadata.namespace}/${app.metadata.name}|${window}`, () => fetchMap(APP_EXTENSION, app, window));

export interface ClusterMap {
  cni: CNI;
  links: Link[];
  start: string;
  since: string;
  until?: string;
  truncated: boolean;
  // false: the user may not see the whole cluster, only the traffic of the
  // namespaces of their applications.
  complete: boolean;
  apps: Application[];
  via?: Application; // the application that authorized the cluster's map
  notes: string[];
}

// A cluster that the user's applications are deployed to.
export interface ClusterGroup {
  key: string;
  name: string;
  apps: Application[];
}

const IN_CLUSTER_URL = 'https://kubernetes.default.svc';
const IN_CLUSTER = 'in-cluster';

export const useClusters = (): Loadable<ClusterGroup[]> => useLoad('clusters', fetchClusters);

async function fetchClusters(): Promise<ClusterGroup[]> {
  const url = argoURL('api/v1/applications');
  url.searchParams.set('fields', 'items.metadata.name,items.metadata.namespace,items.spec.project,items.spec.destination');
  const [list, known] = await Promise.all([
    call<{ items: Application[] | null }>(url),
    // Only for the names: not everyone may list clusters.
    call<{ items: Array<{ server: string; name?: string }> | null }>(argoURL('api/v1/clusters')).then(
      (r) => r.items || [],
      () => [],
    ),
  ]);
  const apps = (list.items || []).sort((a, b) => a.metadata.name.localeCompare(b.metadata.name));
  if (apps.length === 0) {
    throw new Error('No applications to show. Argo CD authorizes the map through an application you can see.');
  }
  const groups = new Map<string, ClusterGroup>();
  for (const app of apps) {
    const d = app.spec.destination || {};
    // A destination has a server or a name; both can refer to one cluster.
    const server = d.server || known.find((c) => c.name === d.name)?.server || (d.name === IN_CLUSTER ? IN_CLUSTER_URL : '');
    const key = server || `name:${d.name}`;
    let g = groups.get(key);
    if (!g) {
      const name = server === IN_CLUSTER_URL ? IN_CLUSTER : d.name || known.find((c) => c.server === server)?.name || server.replace(/^https?:\/\//, '');
      groups.set(key, (g = { key, name, apps: [] }));
    }
    g.apps.push(app);
  }
  return [...groups.values()].sort((a, b) => Number(b.key === IN_CLUSTER_URL) - Number(a.key === IN_CLUSTER_URL) || a.name.localeCompare(b.name));
}

// Waits for a cluster: undefined while the list of clusters loads.
export const useClusterMap = (cluster: ClusterGroup | undefined, window: string): Loadable<ClusterMap> =>
  useLoad(cluster ? `cluster|${cluster.key}|${window}` : '', () => (cluster ? fetchClusterMap(cluster.apps, window) : new Promise<ClusterMap>(() => undefined)));

async function fetchClusterMap(apps: Application[], window: string): Promise<ClusterMap> {
  // One application per destination: those on the same namespace share a map.
  const targets = [...new Map(apps.map((a) => [destination(a), a])).values()];
  try {
    const via = targets[0];
    const map = await fetchMap(CLUSTER_EXTENSION, via, window);
    return { cni: map.cni, links: map.links, start: map.start, since: map.since, until: map.until, truncated: map.truncated, complete: true, apps, via, notes: [] };
  } catch (e: any) {
    if (!denied(e.status)) throw e; // else: no rights on the cluster map
  }

  const links = new Map<string, Link>();
  const errors = new Map<string, number>();
  let truncated = false;
  let cni: CNI = 'calico';
  let start = '';
  let since = '';
  let until: string | undefined;
  let loaded = 0;
  let next = 0;
  const worker = async () => {
    while (next < targets.length) {
      const app = targets[next++];
      try {
        const map = await fetchMap(APP_EXTENSION, app, window);
        loaded++;
        truncated = truncated || map.truncated;
        cni = map.cni;
        start = map.start;
        since = map.since;
        until = map.until;
        // A link between two of the user's namespaces is in both answers.
        map.links.forEach((l) => links.set(linkKey(l), l));
      } catch (e: any) {
        errors.set(e.message, (errors.get(e.message) || 0) + 1);
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, targets.length) }, worker));
  const notes = [...errors].map(([msg, n]) => `${n} application${n === 1 ? '' : 's'} left out: ${msg}`);
  if (loaded === 0) throw new Error(notes.join(' · '));
  return { cni, links: [...links.values()], start, since, until, truncated, complete: false, apps, notes };
}

const destination = (a: Application) => {
  const d = a.spec.destination || {};
  return `${d.server || d.name}|${d.namespace}`;
};

export function linkKey(l: Link): string {
  const end = (e: Link['from']) => `${e.type}/${e.namespace || ''}/${e.name || ''}`;
  return `${end(l.from)}>${end(l.to)}:${l.proto}/${l.port}`;
}

// Where the Access and Policies views read from.
export interface AccessSource {
  key: string;
  load: (window: string) => Promise<AccessResponse>;
  suggest: (window: string, namespace: string, workload: string) => Promise<Suggestion[]>;
}

const suggestFrom = (extension: string, app: Application) => async (window: string, namespace: string, workload: string) =>
  (await fetchFrom<{ suggestions: Suggestion[] }>(extension, app, 'suggest', { window, namespace, workload })).suggestions;

export const appAccess = (app: Application): AccessSource => ({
  key: `${app.metadata.namespace}/${app.metadata.name}`,
  load: (window) => fetchFrom(APP_EXTENSION, app, 'access', { window }),
  suggest: suggestFrom(APP_EXTENSION, app),
});

// The whole cluster, or the namespaces of the user's applications one by one.
export function clusterAccess(map: ClusterMap, cluster: string): AccessSource {
  if (map.via) {
    const via = map.via;
    return { key: `cluster|${cluster}`, load: (window) => fetchFrom(CLUSTER_EXTENSION, via, 'access', { window }), suggest: suggestFrom(CLUSTER_EXTENSION, via) };
  }
  const targets = [...new Map(map.apps.map((a) => [destination(a), a])).values()];
  return {
    key: `apps|${cluster}`,
    load: async (window) => {
      const answers: AccessResponse[] = [];
      let error: Error | undefined;
      let next = 0;
      const worker = async () => {
        while (next < targets.length) {
          const app = targets[next++];
          await fetchFrom<AccessResponse>(APP_EXTENSION, app, 'access', { window }).then(
            (a) => answers.push(a),
            (e) => (error = e),
          );
        }
      };
      await Promise.all(Array.from({ length: Math.min(CONCURRENCY, targets.length) }, worker));
      if (answers.length === 0) throw error || new Error('No applications to show.');
      const all = <T>(pick: (a: AccessResponse) => T[] | undefined) => answers.flatMap((a) => pick(a) || []);
      return {
        cni: answers[0].cni,
        start: answers[0].start,
        since: answers[0].since,
        truncated: answers.some((a) => a.truncated),
        incoming: all((a) => a.incoming),
        outgoing: all((a) => a.outgoing),
        policies: all((a) => a.policies),
        notes: [...new Set(all((a) => a.notes))],
      };
    },
    suggest: (window, namespace, workload) => {
      const app = targets.find((a) => a.spec.destination?.namespace === namespace);
      return app ? suggestFrom(APP_EXTENSION, app)(window, namespace, workload) : Promise.reject(new Error('None of your applications deploys to this namespace.'));
    },
  };
}
