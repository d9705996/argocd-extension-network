import * as React from 'react';
import { useAppMap } from './api';
import { StateMark } from './map';
import { CNI_NAME, workloadOfPod } from './model';
import { Styles } from './styles';
import { Application, LiveResource } from './types';
import { AppPage, ClusterPage, LinkTable } from './views';

const TITLE = 'Network';
const ICON = 'fa-project-diagram';

// Resource tab: who talks to this workload, and whom it talks to.
const ResourceTab = ({ application, resource }: { application: Application; resource: LiveResource }) => {
  const state = useAppMap(application, '1h');
  const m = resource.metadata || {};
  const name = resource.kind === 'Pod' ? workloadOfPod(m.generateName, m.name) : m.name;
  const links = (state.data?.links || []).filter((l) => [l.from, l.to].some((e) => e.type === 'workload' && e.namespace === m.namespace && e.name === name));
  const elsewhere = state.data && m.namespace !== state.data.namespace;
  return (
    <div className='cal cal--panel'>
      <Styles />
      {state.error && <div className='cal-error'>{state.error.message}</div>}
      <p className='cal-muted'>
        Traffic of {resource.kind === 'Pod' ? `the pods of ${name}` : name} in the last hour.
      </p>
      {links.length > 0 ? (
        <div className='cal-card cal-scroll'>
          <LinkTable links={links} />
        </div>
      ) : (
        !state.error && (
          <div className='cal-card cal-empty'>
            {!state.data ? 'Reading flow logs…' : elsewhere ? `Only the application's destination namespace (${state.data.namespace}) is covered.` : 'No traffic in the last hour.'}
          </div>
        )
      )}
    </div>
  );
};

// Status panel item: what is or would be denied in the application's namespace.
const StatusPanel = ({ application, openFlyout }: { application: Application; openFlyout: () => void }) => {
  const { data, error } = useAppMap(application, '1h');
  const denied = data?.links.filter((l) => l.denied > 0).length || 0;
  const staged = data?.links.filter((l) => l.wouldDeny > 0).length || 0;
  return (
    <div className='application-status-panel__item' style={{ cursor: 'pointer' }} onClick={openFlyout}>
      <Styles />
      <div style={{ lineHeight: '19.5px', marginBottom: '0.3em' }}>
        <label className='application-status-panel__item-name' style={{ marginBottom: 0 }}>
          NETWORK
        </label>
      </div>
      <div className='application-status-panel__item-value cal' style={{ fontSize: 14, padding: 0 }}>
        {error && !data ? (
          <span className='cal-muted' title={error.message}>
            unavailable
          </span>
        ) : !data ? (
          <span className='cal-muted'>…</span>
        ) : denied > 0 ? (
          <span>
            <StateMark state='denied' /> {denied} denied
          </span>
        ) : staged > 0 ? (
          <span title='By a staged policy once it is enforced, or by a policy that is newer than the connection'>
            <StateMark state='staged' /> {staged} would be denied
          </span>
        ) : (
          <span>
            <StateMark state='allowed' /> nothing denied
          </span>
        )}
      </div>
      <div className='application-status-panel__item-name' style={{ color: '#8FA4B1', fontSize: 12 }}>
        {data ? `${CNI_NAME[data.cni]} · ` : ''}last hour
      </div>
    </div>
  );
};

// Kinds that own pods. Groups are matched literally; the core group is "".
const KINDS: Array<[string, string]> = [
  ['apps', 'Deployment'],
  ['apps', 'StatefulSet'],
  ['apps', 'DaemonSet'],
  ['argoproj.io', 'Rollout'],
  ['', 'Pod'],
];

((window: Window) => {
  const api = (window as any).extensionsAPI;
  if (!api) return;
  for (const [group, kind] of KINDS) {
    api.registerResourceExtension(ResourceTab, group, kind, TITLE, { icon: `fa ${ICON}` });
  }
  api.registerStatusPanelExtension(StatusPanel, TITLE, 'calico', AppPage);
  // Left navigation page. Argo CD appends extension pages to the end of the
  // navigation; the position can't be chosen.
  if (api.registerSystemLevelExtension) {
    api.registerSystemLevelExtension(ClusterPage, TITLE, '/network', ICON);
  }
  // Extra view in each application (next to tree / network / list).
  if (api.registerAppViewExtension) {
    api.registerAppViewExtension(AppPage, TITLE, ICON);
  }
})(window);
