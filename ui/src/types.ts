// Minimal shapes of what Argo CD passes to extensions.
export interface Application {
  metadata: { name: string; namespace?: string };
  spec: { project?: string; destination?: { server?: string; name?: string; namespace?: string } };
}

export interface LiveResource {
  apiVersion?: string;
  kind?: string;
  metadata?: { name?: string; namespace?: string; generateName?: string };
}

// Backend API (backend/internal/server, backend/internal/flows).
export type EndpointType = 'workload' | 'host' | 'networkset' | 'public' | 'private' | 'kubeapi';

export interface Endpoint {
  type: EndpointType;
  namespace?: string;
  name?: string;
}

export type Direction = 'egress' | 'ingress';

export interface Policy {
  kind: string;
  namespace?: string;
  name: string;
  tier?: string;
  direction: Direction;
  action: 'allow' | 'deny' | 'audit'; // audit: denies, but Cilium's audit mode lets it through
  implicit?: boolean; // no rule matched
}

export interface Link {
  from: Endpoint;
  to: Endpoint;
  service?: string;
  port: number;
  proto: string;
  allowed: number;
  denied: number;
  wouldDeny: number;
  bytesSent: number;
  bytesRecv: number;
  noReply?: boolean;
  domains?: string[]; // what internet addresses were looked up as (Cilium)
  unnamed?: boolean; // and some without a name
  deniedAt?: Direction[];
  policies: Policy[];
  staged?: Policy[];
  open?: Direction[];
}

export type CNI = 'calico' | 'cilium' | 'gke-dataplane-v2';

export interface MapResponse {
  scope: 'cluster' | 'namespace';
  cluster: string; // as Argo CD names it
  cni: CNI;
  namespace?: string;
  window: string;
  start: string;
  end: string;
  since: string; // the oldest traffic there is
  until?: string; // set while Hubble Relay is out of reach: the last traffic
  links: Link[];
  truncated: boolean;
}

// GET access (backend/internal/policy).
export type Reach = 'all' | 'some' | 'none';

export interface User extends Endpoint {
  connections: number;
  closed?: boolean; // not permitted by today's policies
}

export interface Incoming {
  namespace: string;
  workload: string;
  port: number;
  proto: string;
  portName?: string;
  policies: string[];
  total: number;
  allowed: number;
  unused: number;
  internet: Reach;
  peers?: Array<{ namespace: string; allowed: number; total: number; workloads: string[] }>;
  hiddenPeers?: number;
  users: User[];
}

export interface Outgoing {
  namespace: string;
  workload: string;
  policies: string[];
  internet: Reach;
  internetUsed: number;
  reachable: number;
  reached: number;
}

export interface Pair {
  from: string;
  to: string;
  total: number;
  allowed: number;
  used: number;
}

export interface PolicyReport {
  kind: string;
  namespace?: string;
  name: string;
  tier: string;
  staged: boolean;
  delete?: boolean;
  created: string;
  selector: string;
  types: Direction[];
  workloads: string[];
  rules: Array<{ direction: Direction; action: string; peers: string[]; ports: string[]; hits: number }>;
  unmatched?: Partial<Record<Direction, number>>;
  wouldDeny?: Link[];
  rulesHidden?: boolean;
}

export interface AccessResponse {
  cni: CNI;
  start: string;
  since: string;
  truncated: boolean;
  incoming: Incoming[];
  outgoing: Outgoing[];
  policies: PolicyReport[];
  pairs?: Pair[];
  notes?: string[];
}

export interface Suggestion {
  namespace: string;
  workload: string;
  direction: Direction;
  name: string;
  staged: string; // empty on Cilium, which has no staged policies
  enforced: string;
  warnings: string[];
  covered: string[];
  trying: string[];
}
