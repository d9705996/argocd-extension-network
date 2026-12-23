import * as React from 'react';
import { AccessSource, Loadable } from './api';
import { StateMark } from './map';
import { compact, endpointLabel, isSystem } from './model';
import { AccessResponse, Direction, Incoming, Outgoing, PolicyReport, Reach, Suggestion } from './types';
import { LinkTable, Seg } from './views';

interface Props {
  state: Loadable<AccessResponse>;
  source: AccessSource;
  window: string;
  search: string;
  system: boolean;
}

const matches = (search: string, ...values: Array<string | undefined>) => {
  const q = search.trim().toLowerCase();
  return !q || values.some((v) => (v || '').toLowerCase().includes(q));
};

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function Chips<K extends string>({ value, options, onChange }: { value: K; options: Array<[K, string, number, string?]>; onChange: (k: K) => void }) {
  return (
    <div className='cal-chips'>
      {options.map(([k, label, n, title]) => (
        <button key={k} className={`cal-chip${value === k ? ' cal-chip--on' : ''}`} aria-pressed={value === k} title={title} onClick={() => onChange(k)}>
          {label} <b>{n}</b>
        </button>
      ))}
    </div>
  );
}

function Waiting({ state }: { state: Loadable<AccessResponse> }) {
  if (state.error) return <div className='cal-error'>{state.error.message}</div>;
  return <div className='cal-card cal-empty'>Comparing policies with traffic…</div>;
}

function Notes({ data }: { data: AccessResponse }) {
  return (
    <>
      {(data.notes || []).map((n) => (
        <div className='cal-notice' key={n}>
          <i className='fa fa-exclamation-triangle' /> {n}
        </div>
      ))}
    </>
  );
}

// --- Access: what policies permit against what was used

type InFilter = 'all' | 'open' | 'unused' | 'idle';

export function AccessView(props: Props) {
  const { state, search, system } = props;
  const [direction, setDirection] = React.useState<Direction>('ingress');
  const [inFilter, setInFilter] = React.useState<InFilter>('all');
  const [outFilter, setOutFilter] = React.useState<'all' | 'internet' | 'unused'>('all');
  const data = state.data;
  if (!data) return <Waiting state={state} />;

  const incoming = data.incoming.filter(
    (r) => (system || !isSystem(r.namespace)) && matches(search, r.namespace, r.workload, String(r.port), r.portName, ...r.policies, ...r.users.map((u) => u.name)),
  );
  const outgoing = data.outgoing.filter((r) => (system || !isSystem(r.namespace)) && matches(search, r.namespace, r.workload, ...r.policies));
  const inKinds: Record<InFilter, (r: Incoming) => boolean> = {
    all: () => true,
    open: (r) => r.policies.length === 0,
    unused: (r) => r.unused > 0,
    idle: (r) => r.users.length === 0,
  };
  const outKinds = {
    all: () => true,
    internet: (r: Outgoing) => r.internet !== 'none',
    unused: (r: Outgoing) => r.internet !== 'none' && r.internetUsed === 0,
  };
  const permitted = incoming.reduce((n, r) => n + r.allowed, 0);
  const unused = incoming.reduce((n, r) => n + r.unused, 0);

  return (
    <>
      <Notes data={data} />
      <div className='cal-toolbar'>
        <Seg value={direction} options={[['ingress', 'Who can connect'], ['egress', 'What it can reach']]} onChange={(v) => setDirection(v as Direction)} />
        {direction === 'ingress' ? (
          <Chips
            value={inFilter}
            onChange={setInFilter}
            options={[
              ['all', 'All ports', incoming.length],
              ['open', 'Open to any pod', incoming.filter(inKinds.open).length, 'No ingress policy selects the workload'],
              ['unused', 'Unused access', incoming.filter(inKinds.unused).length, 'Some workloads may connect but did not'],
              ['idle', 'Nobody connected', incoming.filter(inKinds.idle).length],
            ]}
          />
        ) : (
          <Chips
            value={outFilter}
            onChange={setOutFilter}
            options={[
              ['all', 'All workloads', outgoing.length],
              ['internet', 'May reach the internet', outgoing.filter(outKinds.internet).length],
              ['unused', 'May, but did not', outgoing.filter(outKinds.unused).length, 'The internet is permitted and was not used'],
            ]}
          />
        )}
        {direction === 'ingress' && permitted > 0 && (
          <span className='cal-muted' title='Counted as one workload that may connect to one port'>
            Policies permit {compact(permitted)} paths, {compact(permitted - unused)} were used
          </span>
        )}
      </div>
      <div className='cal-card cal-scroll'>
        {direction === 'ingress' ? (
          <IncomingTable rows={incoming.filter(inKinds[inFilter])} {...props} />
        ) : (
          <OutgoingTable rows={outgoing.filter(outKinds[outFilter])} {...props} />
        )}
      </div>
    </>
  );
}

const PAGE = 200;

// A table whose rows open to show more.
function Rows<T>(props: { head: string[]; rows: T[]; id: (r: T) => string; cells: (r: T) => React.ReactNode[]; detail: (r: T) => React.ReactNode; empty: string }) {
  const [open, setOpen] = React.useState<string>();
  const [limit, setLimit] = React.useState(PAGE);
  if (props.rows.length === 0) return <div className='cal-empty'>{props.empty}</div>;
  return (
    <>
      <table className='cal-table cal-table--open'>
        <thead>
          <tr>
            <th />
            {props.head.map((h) => (
              <th key={h}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {props.rows.slice(0, limit).map((r) => {
            const id = props.id(r);
            const on = open === id;
            return (
              <React.Fragment key={id}>
                <tr className='cal-row' onClick={() => setOpen(on ? undefined : id)}>
                  <td>
                    <button
                      className='cal-name'
                      aria-expanded={on}
                      aria-label={`Details of ${id}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        setOpen(on ? undefined : id);
                      }}>
                      <i className={`fa fa-chevron-${on ? 'down' : 'right'}`} />
                    </button>
                  </td>
                  {props.cells(r).map((c, i) => (
                    <td key={i}>{c}</td>
                  ))}
                </tr>
                {on && (
                  <tr className='cal-row__detail'>
                    <td />
                    <td colSpan={props.head.length}>{props.detail(r)}</td>
                  </tr>
                )}
              </React.Fragment>
            );
          })}
        </tbody>
      </table>
      {props.rows.length > limit && (
        <button className='cal-btn cal-more' onClick={() => setLimit(limit + PAGE)}>
          Show more ({props.rows.length - limit} left)
        </button>
      )}
    </>
  );
}

const Named = ({ name, sub }: { name: React.ReactNode; sub?: React.ReactNode }) => (
  <>
    <div>{name}</div>
    {sub && <div className='cal-muted'>{sub}</div>}
  </>
);

const PolicyNames = ({ names, none }: { names: string[]; none: string }) =>
  names.length === 0 ? <span className='cal-muted'>{none}</span> : <>{names.map((n) => <div key={n}>{n}</div>)}</>;

const OUTSIDE: Record<Reach, string> = { all: 'Permitted', some: 'Some addresses or ports', none: 'Not permitted' };

function IncomingTable({ rows, ...props }: Props & { rows: Incoming[] }) {
  return (
    <Rows
      rows={rows}
      empty='No ports match.'
      id={(r) => `${r.namespace}/${r.workload}:${r.port}/${r.proto}`}
      head={['Workload', 'Port', 'May connect', 'Did connect', 'Never used', 'From outside', 'Ingress policies']}
      cells={(r) => [
        <Named name={r.workload} sub={r.namespace} />,
        <Named name={`${r.port}${r.proto === 'TCP' ? '' : `/${r.proto.toLowerCase()}`}`} sub={r.portName} />,
        r.policies.length === 0 ? (
          <Named
            name={
              <span className='cal-warn'>
                <i className='fa fa-lock-open' /> Any pod
              </span>
            }
            sub={`${r.allowed} of ${plural(r.total, 'workload')}`}
          />
        ) : (
          `${r.allowed} of ${plural(r.total, 'workload')}`
        ),
        r.users.length === 0 ? (
          <span className='cal-muted'>nobody</span>
        ) : (
          <>
            {r.users.slice(0, 3).map((u, i) => (
              <div key={i}>
                {endpointLabel(u)} {u.namespace && <span className='cal-muted'>{u.namespace}</span>}
              </div>
            ))}
            {r.users.length > 3 && <div className='cal-muted'>and {r.users.length - 3} more</div>}
          </>
        ),
        r.unused > 0 ? plural(r.unused, 'workload') : <span className='cal-muted'>—</span>,
        <span title='What policies admit. A Service of type LoadBalancer or NodePort is needed as well.'>{OUTSIDE[r.internet]}</span>,
        <PolicyNames names={r.policies} none='none' />,
      ]}
      detail={(r) => (
        <div className='cal-split'>
          <div>
            <h5>Who may connect</h5>
            {!r.peers ? (
              r.allowed === 0 ? (
                <p>No workload.</p>
              ) : (
                <p>Every workload in the cluster{r.policies.length > 0 && ': the policies admit them all'}.</p>
              )
            ) : (
              <ul className='cal-list'>
                {r.peers.map((p) => {
                  const did = new Set(r.users.filter((u) => u.namespace === p.namespace).map((u) => u.name));
                  return (
                    <li key={p.namespace}>
                      <b>{p.namespace}</b>{' '}
                      {p.workloads.map((w, i) => (
                        <React.Fragment key={w}>
                          {i > 0 && ', '}
                          {did.has(w) ? w : <span className='cal-muted'>{w} (never did)</span>}
                        </React.Fragment>
                      ))}
                      {p.allowed > p.workloads.length && <span className='cal-muted'> and {p.allowed - p.workloads.length} that never did</span>}
                    </li>
                  );
                })}
                {!!r.hiddenPeers && <li className='cal-muted'>{plural(r.hiddenPeers, 'other namespace')} that never did</li>}
              </ul>
            )}
            {r.policies.length === 0 && r.allowed < r.total && (
              <p className='cal-muted'>The other {plural(r.total - r.allowed, 'workload')} can’t because of their own egress policies.</p>
            )}
            <h5>Who did, last {props.window}</h5>
            {r.users.length === 0 ? (
              <p>Nobody.</p>
            ) : (
              <ul className='cal-list'>
                {r.users.map((u, i) => (
                  <li key={i}>
                    {endpointLabel(u)} {u.namespace && <span className='cal-muted'>{u.namespace}</span>} · {plural(u.connections, 'connection')}
                    {u.closed && <span className='cal-warn'> no longer permitted: the policies changed since</span>}
                  </li>
                ))}
              </ul>
            )}
          </div>
          <Suggest {...props} namespace={r.namespace} workload={r.workload} direction='ingress' />
        </div>
      )}
    />
  );
}

function OutgoingTable({ rows, ...props }: Props & { rows: Outgoing[] }) {
  return (
    <Rows
      rows={rows}
      empty='No workloads match.'
      id={(r) => `${r.namespace}/${r.workload}`}
      head={['Workload', 'Internet', 'Internet used', 'Ports in the cluster', 'Egress policies']}
      cells={(r) => [
        <Named name={r.workload} sub={r.namespace} />,
        OUTSIDE[r.internet],
        r.internetUsed > 0 ? plural(r.internetUsed, 'connection') : <span className={r.internet === 'none' ? 'cal-muted' : ''}>never</span>,
        `used ${r.reached} of ${r.reachable} it may reach`,
        <PolicyNames names={r.policies} none='none: everything is permitted' />,
      ]}
      detail={(r) => <Suggest {...props} namespace={r.namespace} workload={r.workload} direction='egress' />}
    />
  );
}

// --- Suggested policy

function Suggest({ state, source, window, namespace, workload, direction }: Props & { namespace: string; workload: string; direction: Direction }) {
  const [result, setResult] = React.useState<{ s?: Suggestion; error?: string; loading?: boolean }>({});
  const [mode, setMode] = React.useState<'staged' | 'enforced'>('staged');
  const [copied, setCopied] = React.useState(false);
  React.useEffect(() => setResult({}), [window]);
  if (state.data?.cni === 'gke-dataplane-v2') return null;
  const load = () => {
    setResult({ loading: true });
    source.suggest(window, namespace, workload).then(
      (all) => {
        const s = all.find((x) => x.direction === direction);
        setResult(s ? { s } : { error: 'The workload no longer runs.' });
      },
      (e) => setResult({ error: e.message }),
    );
  };
  const s = result.s;
  const staged = !!s?.staged && mode === 'staged';
  const what = direction === 'ingress' ? 'connects to' : 'is reached by';
  return (
    <div className='cal-suggest'>
      <h5>Policy from traffic</h5>
      {result.error && <div className='cal-error'>{result.error}</div>}
      {!s ? (
        <>
          <p className='cal-muted'>
            {direction === 'ingress'
              ? `A network policy that permits only what connected to ${workload} in the last ${window}.`
              : `A network policy that permits only what ${workload} connected to in the last ${window}, and DNS.`}
          </p>
          <button className='cal-btn' onClick={load} disabled={result.loading}>
            {result.loading ? 'Writing…' : 'Suggest a policy'}
          </button>
        </>
      ) : (
        <>
          {s.covered.length > 0 && (
            <p>
              {s.covered.join(', ')} already {s.covered.length === 1 ? 'applies' : 'apply'} here. Policies{s.staged ? ' of the same tier' : ''} add up, so this one
              would not narrow what they permit: use it to replace them.
            </p>
          )}
          {s.trying.length > 0 && <p>Already staged: {s.trying.join(', ')}. See the Policies view for what it would deny.</p>}
          {s.warnings.length > 0 && (
            <ul className='cal-list'>
              {s.warnings.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
          )}
          <div className='cal-toolbar'>
            {s.staged && <Seg value={mode} options={[['staged', 'Try it (staged)'], ['enforced', 'Enforce']]} onChange={(v) => setMode(v as 'staged' | 'enforced')} />}
            <button
              className='cal-btn'
              onClick={() =>
                copy(staged ? s.staged : s.enforced).then((ok) => {
                  setCopied(ok);
                  globalThis.setTimeout(() => setCopied(false), 2000);
                })
              }>
              {copied ? 'Copied' : 'Copy YAML'}
            </button>
          </div>
          <p className='cal-muted'>
            {staged
              ? 'Commit it to the application’s repository. It blocks nothing; the Policies view then shows what it would deny.'
              : `Enforcing it blocks everything else that ${what} ${workload}, including jobs that did not run in the last ${window}.`}
            {!s.staged && ' Cilium has no staged policies. Its policy audit mode, set per pod or for the whole cluster, shows what would be denied without blocking it.'}
          </p>
          <pre className='cal-yaml' tabIndex={0}>
            {staged ? s.staged : s.enforced}
          </pre>
        </>
      )}
    </div>
  );
}

// The clipboard API needs HTTPS, which not every Argo CD has.
async function copy(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const area = document.createElement('textarea');
    area.value = text;
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand('copy');
    area.remove();
    return ok;
  }
}

// --- Policies: what each rule did

type PolicyFilter = 'all' | 'staged' | 'unused' | 'nothing';

const hits = (p: PolicyReport) => p.rules.reduce((n, r) => n + r.hits, 0);
const unmatched = (p: PolicyReport) => Object.values(p.unmatched || {}).reduce((a, b) => a + (b || 0), 0);
const unusedRules = (p: PolicyReport) => p.rules.filter((r) => r.hits === 0).length;

const KIND: Record<string, string> = { CalicoNetworkPolicy: 'Calico NetworkPolicy' };

export function PoliciesView({ state, window, search, system }: Props) {
  const [filter, setFilter] = React.useState<PolicyFilter>('all');
  const data = state.data;
  if (!data) return <Waiting state={state} />;
  const shown = data.policies.filter(
    (p) => (system || (!isSystem(p.namespace) && !isSystem(p.tier))) && matches(search, p.namespace, p.name, p.kind, p.tier, p.selector, ...p.workloads),
  );
  const kinds: Record<PolicyFilter, (p: PolicyReport) => boolean> = {
    all: () => true,
    staged: (p) => p.staged,
    unused: (p) => unusedRules(p) > 0,
    nothing: (p) => p.workloads.length === 0,
  };
  return (
    <>
      <Notes data={data} />
      <div className='cal-toolbar'>
        <Chips
          value={filter}
          onChange={setFilter}
          options={[
            ['all', 'All policies', shown.length],
            ...(data.cni === 'calico' ? [['staged', 'Staged', shown.filter(kinds.staged).length] as [PolicyFilter, string, number]] : []),
            ['unused', 'With unused rules', shown.filter(kinds.unused).length],
            ['nothing', 'Select no pods', shown.filter(kinds.nothing).length],
          ]}
        />
      </div>
      <div className='cal-card cal-scroll'>
        <Rows
          rows={shown.filter(kinds[filter])}
          empty={data.policies.length === 0 ? 'There are no network policies: every pod may connect to every pod.' : 'No policies match.'}
          id={(p) => `${p.kind} ${p.namespace || ''}/${p.name}`}
          head={['Policy', 'Applies to', `Last ${window}`, 'Rules']}
          cells={(p) => [
            <Named
              name={
                <>
                  {p.name} {p.staged && <span className='cal-tag'>staged</span>}
                </>
              }
              sub={`${KIND[p.kind] || p.kind}${p.namespace ? ` · ${p.namespace}` : ''}${p.tier !== 'default' ? ` · tier ${p.tier}` : ''}`}
            />,
            p.workloads.length === 0 ? <span className='cal-warn'>no pods</span> : <Named name={plural(p.workloads.length, 'workload')} sub={p.types.join(', ')} />,
            <Verdict p={p} since={data.since} />,
            p.rulesHidden ? (
              <span className='cal-muted'>cluster-wide</span>
            ) : p.rules.length === 0 ? (
              <span className='cal-muted'>none: denies all</span>
            ) : unusedRules(p) > 0 ? (
              <span>{p.rules.length === 1 ? 'not used' : `${unusedRules(p)} of ${p.rules.length} not used`}</span>
            ) : (
              <span className='cal-muted'>{p.rules.length === 1 ? 'used' : `all ${p.rules.length} used`}</span>
            ),
          ]}
          detail={(p) => <PolicyDetail p={p} window={window} since={data.since} />}
        />
      </div>
    </>
  );
}

function Verdict({ p, since }: { p: PolicyReport; since: string }) {
  if (p.delete) return <>Stages the removal of a policy</>;
  if (p.staged) {
    const n = (p.wouldDeny || []).reduce((sum, l) => sum + l.wouldDeny, 0);
    if (n > 0)
      return (
        <span>
          <StateMark state='staged' /> would deny {plural(n, 'connection')}
        </span>
      );
    if (hits(p) === 0) return <span className='cal-muted'>no traffic evaluated yet</span>;
    // How long it has been watching decides what this is worth.
    const from = Math.max(new Date(p.created).getTime(), new Date(since).getTime());
    const minutes = Math.max(1, Math.round((Date.now() - from) / 60_000));
    return (
      <Named
        name={
          <span>
            <StateMark state='allowed' /> would deny nothing it saw
          </span>
        }
        sub={`watching for ${minutes < 120 ? plural(minutes, 'minute') : plural(Math.round(minutes / 60), 'hour')}`}
      />
    );
  }
  const n = unmatched(p);
  return (
    <Named
      name={hits(p) > 0 ? `${compact(hits(p))} connections matched` : <span className='cal-muted'>no connection matched</span>}
      sub={
        n > 0 && (
          <span>
            <StateMark state='denied' /> {plural(n, 'connection')} denied: no rule allows {n === 1 ? 'it' : 'them'}
          </span>
        )
      }
    />
  );
}

function PolicyDetail({ p, window, since }: { p: PolicyReport; window: string; since: string }) {
  const created = new Date(p.created);
  // A policy can't have matched what passed before it existed.
  const young = created.getTime() > new Date(since).getTime();
  return (
    <>
      <p className='cal-muted'>
        {p.selector && <>Selects {p.selector}. </>}
        {young && <>Created {created.toLocaleString()}: the numbers start there, not {window} ago.</>}
      </p>
      {p.workloads.length > 0 && <p>{p.workloads.slice(0, 12).join(', ')}{p.workloads.length > 12 && ` and ${p.workloads.length - 12} more`}</p>}
      {p.rulesHidden && <p className='cal-muted'>The rules of cluster-wide policies are shown to those who may see the whole cluster.</p>}
      {p.rules.length > 0 && (
        <table className='cal-table cal-rules'>
          <thead>
            <tr>
              <th>Rule</th>
              <th>{p.types.length > 1 ? 'From / to' : p.types[0] === 'egress' ? 'To' : 'From'}</th>
              <th>Ports</th>
              <th className='cal-right'>Connections</th>
            </tr>
          </thead>
          <tbody>
            {p.rules.map((r, i) => (
              <tr key={i}>
                <td className='cal-nowrap'>
                  {r.action} {r.direction}
                </td>
                <td>
                  {r.peers.map((x) => (
                    <div key={x}>{x}</div>
                  ))}
                </td>
                <td>
                  {r.ports.map((x) => (
                    <div key={x}>{x}</div>
                  ))}
                </td>
                <td className='cal-right cal-nowrap'>{r.hits > 0 ? compact(r.hits) : <span className='cal-warn'>not used</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {(p.wouldDeny || []).length > 0 && (
        <>
          <h5>What it would deny</h5>
          <LinkTable links={p.wouldDeny!} />
        </>
      )}
      {p.staged && !p.delete && (p.wouldDeny || []).length === 0 && hits(p) > 0 && (
        <p>It permitted all the traffic it saw. To enforce it, replace the staged policy with the same NetworkPolicy, after a window that covers your rarest jobs.</p>
      )}
    </>
  );
}
