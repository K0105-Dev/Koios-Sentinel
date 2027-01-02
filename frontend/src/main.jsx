import ReviewedUpdates from './ReviewedUpdates.jsx';
import Requests from './Requests.jsx';
import Outcomes from './Outcomes.jsx';
import Ask from './Ask.jsx';
import Devices from './Devices.jsx';
import {Health, Inventory, WeeklyPlan, Pilot, ScanGaps, FindingLabel} from './Evidence.jsx';
import React, {useEffect, useRef, useState} from 'react';
import {createRoot} from 'react-dom/client';
import './style.css';

const fragment = new URLSearchParams(window.location.hash.slice(1));
const initialReportId = fragment.get('report');
const token = fragment.get('token') || sessionStorage.getItem('koios-session') || '';
if (fragment.has('token')) {
  sessionStorage.setItem('koios-session', token);
  history.replaceState(null, '', window.location.pathname);
}
async function api(path, options={}) {
  const response = await fetch('/api/' + path, {...options, headers: {Authorization: 'Bearer ' + token, ...(options.body ? {'Content-Type':'application/json'} : {})}, cache: 'no-store'});
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Could not load local state');
  return data;
}
const eventNames = {vault_recovery:'File move recovery', defender: 'Microsoft Defender', incident: 'Application incident', health: 'Device health', inventory: 'Software inventory', watchdog: 'Worker watchdog', scan: 'Antivirus', integrity: 'File integrity', wazuh: 'Wazuh alerts', system_snapshot: 'System snapshot', monthly_review: 'Monthly review'};
const date = value => new Date(value).toLocaleString();
function ScanControls({status, refresh, service}) {
  const {options, frequency, platform, timer_state} = status.scan_control;
  const running = status.scan_control.manual_running || service?.state === 'running';
  const scheduleNotice = {inactive:'Scan timer is inactive.', not_enabled:'Scan timer is not enabled at login.',
    custom:'Custom scan schedule detected.', unverified:'Scan schedule could not be verified.'}[timer_state];
  const [pending, setPending] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const disabled = busy || status.emergency_stop || status.maintenance_mode;
  const labels = {daily:'Daily', twice_daily:'Twice a day', weekly:'Weekly'};
  async function submit(action) {
    setBusy(true); setNotice('');
    try {
      await api('scan-control', {method:'POST', body:JSON.stringify({action})});
      setPending('');
      setNotice(action === 'start' ? 'Scan requested. Check report history for results.' : 'Schedule saved.');
      await refresh();
    } catch (e) { setNotice(e.message); }
    finally { setBusy(false); }
  }
  return <section className="panel queue-row" aria-label="Scan controls">
    <div><strong>{platform === 'windows' ? 'Microsoft Defender scan' : 'Downloads and temporary folders'}</strong>
      <p>{scheduleNotice || labels[frequency]}{service?.next_due && ' · Next scan ' + date(service.next_due)}</p>
      <span role="status">{notice}</span></div>
    <button disabled={disabled || running || status.scan_control.manual_available === false} onClick={() => submit('start')}>
      {running ? 'Scanning…' : 'Scan now'}</button>
    {status.scan_control.manual_available === false && <small>Install the manual scan service to use Scan now.</small>}
    {options.length > 0 ? <>
    <label>Scan frequency <select disabled={disabled} value={pending || frequency}
      onChange={event => {setPending(event.target.value); setNotice('');}}>
      {options.map(key => <option key={key} value={key}>{labels[key]}</option>)}
    </select></label>
    <button disabled={disabled || !pending || pending === frequency} onClick={() => submit(pending)}>Save schedule</button>
    </> : <small>Check the systemd user timer before changing frequency.</small>}
  </section>;
}

function Badge({value}) { return <span className={'badge ' + value}>{value}</span>; }
function Empty({children}) { return <div className="empty">{children}</div>; }

const nextSteps = {
  inspect_local_report: 'Inspect the local report', rescan: 'Run another scan',
  review_signature_update: 'Review a signature update',
  review_in_trusted_environment: 'Review from a trusted environment', no_action: 'No action suggested'
};
function ReviewResult({result}) {
  return <div className="review-result"><Badge value={result.risk}/><p>{result.summary}</p>
    <h3>Evidence</h3><ul>{result.evidence.map((item, i) => <li key={i}>{item}</li>)}</ul>
    <h3>Uncertainty</h3><p>{result.uncertainty}</p>
    <h3>Suggested next step</h3><p>{nextSteps[result.next_step] || 'Inspect the local report'}</p>
    <small>Advisory only. This review cannot authorize or execute an action.</small></div>;
}

function Discovery({disabled, onReport}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function diagnose(event) {
    event.preventDefault();
    const body = Object.fromEntries(new FormData(event.currentTarget));
    setBusy(true);
    setError('');
    try {
      const result = await api('diagnose', {method:'POST', body:JSON.stringify(body)});
      await onReport(result.id);
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }
  return <details className="panel discovery">
    <summary>Missing a device or shared service?</summary>
    <p>Check local network and discovery settings. Use the same alias for related failures. Names stay on this computer unless you enabled a specific .local lookup. Enter an IP address or a name from /etc/hosts to check recent outbound UFW blocks. For printing, enter the local CUPS queue name to check whether it accepts jobs.</p>
    <form className="record-controls" onSubmit={diagnose}>
      <select name="application" aria-label="Affected service"><option>Printing</option><option>File sharing</option><option>Other device</option></select>
      <input name="dependency" aria-label="Device alias" placeholder="Device alias" required maxLength={80}/>
      <button disabled={busy || disabled}>{busy ? 'Checking…' : 'Diagnose now'}</button>
    </form>
    {error && <p role="alert">{error}</p>}
  </details>;
}

function SoftwareReview({item, inspect}) {
  return <section className="panel" aria-label="Software review">
    <div className="panel-heading"><h2>Software review</h2><span>{date(item.collected)}</span></div>
    <div className="queue-row"><div>
      <strong>{item.offers == null ? 'APT offers unavailable' : item.offers + ' cached APT offers for review'}</strong>
      {item.changed != null && <p>{item.changed} new or changed since the previous successful APT check.</p>}
      {item.snap_offers != null && <p>Snap offers for review · {item.snap_offers}</p>}
      {item.issues == null ? <p>Package configuration unknown.</p> : item.issues > 0 &&
        <p>Debian package records needing attention · {item.issues}</p>}
      {item.stale == null ? <p>ClamAV definition age unknown.</p> : item.stale &&
        <p className="danger-text">ClamAV definitions were older than 48 hours.</p>}
      {item.restart === 'requested' && <p>System reboot requested.</p>}
      {item.gaps > 0 && <small>Coverage gaps · {item.gaps}</small>}
    </div><button onClick={() => inspect(item.id)}>Review software</button></div>
  </section>;
}

function IncidentEvidence({report, disabled, onReport}) {
  const facts = report.evidence;
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState('');
  async function retry() {
    setBusy(true);
    setError('');
    try {
      const result = await api('recheck', {method:'POST', body:JSON.stringify({report_id:report.id})});
      await onReport(result.id);
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }
  const labels = {network:'Network link', memory_pressure:'Memory pressure', resolver_configured:'DNS resolver configured', ipv4_default_route:'IPv4 default route', discovery_service:'Avahi discovery service'};
  if ('hosts_addresses' in facts) labels.hosts_addresses = 'Matching addresses in /etc/hosts';
  if ('ufw_outbound' in facts) labels.ufw_outbound = 'Outbound UFW blocks to peer (10 min)';
  if ('print_queue' in facts) labels.print_queue = 'Local print queue';
  if ('service_state' in facts) labels.service_state = 'Current user service state';
  if ('service_result' in facts) labels.service_result = 'Service failure reason';
  if ('main_exit_status' in facts) labels.main_exit_status = 'Main process exit code';
  if ('launch_denied' in facts) labels.launch_denied = 'Application launch denied';
  if ('apparmor_denials' in facts) labels.apparmor_denials = 'Visible AppArmor denials during this run';
  if ('main_signal' in facts) labels.main_signal = 'Main process signal';
  const value = v => v == null ? 'Unavailable' : typeof v === 'boolean' ? (v ? 'Yes' : 'No') : String(v).replaceAll('_',' ').replaceAll('-',' ');
  return <section aria-label="Local diagnostic checks"><h3>Local diagnostic checks</h3>
    {Object.entries(labels).map(([key,label]) => <div key={key} className="queue-row"><strong>{label}</strong><span>{report.previous_values && key in report.previous_values && <small>Previously {value(report.previous_values[key])} → </small>}{value(facts[key])}</span></div>)}
    {facts.ufw_outbound > 0 && <section className="notice" aria-label="Blocked destinations">
      <h3>Blocked destinations</h3>
      <p>Reported by {report.application}. The firewall log does not identify the sending application. No access change is available.</p>
      {(facts.ufw_endpoints ?? []).map(({peer,protocol,port,blocks}) =>
        <div className="queue-row" key={JSON.stringify([peer,protocol,port])}>
          <strong>{peer}</strong><span>{protocol} port {port} · {blocks} {blocks === 1 ? 'block' : 'blocks'}</span>
        </div>)}
      {facts.ufw_outbound > (facts.ufw_endpoints ?? []).reduce((sum,row) => sum + row.blocks, 0) &&
        <p>Some blocks have no verified TCP or UDP destination port.</p>}
    </section>}
    {report.recheck_of && <p>{Object.keys(report.previous_values).length ? 'Changed readings are marked above.' : 'No change in comparable readings.'}</p>}
    <button disabled={busy || disabled} onClick={retry}>{busy ? 'Checking…' : 'Retry diagnostics'}</button>
    <p>Repeats local checks only. The application and its original operation will not restart.</p>
    {report.discovery_refresh && <section className="notice" aria-label="Discovery lookup">
      <h3>Owner-enabled IPv4 lookup</h3>
      <p>{report.discovery_refresh.state.replaceAll('_',' ')} · Attempts {report.discovery_refresh.attempts} · {date(report.discovery_refresh.updated)}</p>
      <p>A resolved name does not confirm the service is available. No application operation was replayed.</p>
    </section>}
    <Outcomes report={report} api={api}/>
    {error && <p role="alert">{error}</p>}
  </section>;
}

function ObservationControls({status, refresh}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const {emergency_stop:stopped, maintenance_mode:maintenance, pause_ids:ids} = status;
  async function change(action, key) {
    if (key) {
      const question = key === 'emergency_stop' ?
        'Clear emergency stop? Cancelled approvals stay cancelled.' :
        'End maintenance mode and allow nonessential work again?';
      if (!window.confirm(question)) return;
    }
    setBusy(true);
    setError('');
    try {
      const body = key ? {action, pause_id:ids[key]} : {action};
      await api('observation-control', {method:'POST', body:JSON.stringify(body)});
      await refresh();
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }
  return <section className="observation-controls" aria-label="Observation controls">
    <div className="record-controls">
      {stopped ?
        <button disabled={busy} onClick={() => change('resume','emergency_stop')}>Clear emergency stop</button> :
        <button className="stop-button" disabled={busy} onClick={() => change('stop')}>Emergency stop</button>}
      {maintenance ?
        <button disabled={busy} onClick={() => change('maintenance_off','maintenance_mode')}>End maintenance mode</button> :
        <button disabled={busy} onClick={() => change('maintenance_on')}>Start maintenance mode</button>}
    </div>
    <small>{stopped ? 'Cancelled approvals stay cancelled.' : 'Emergency stop cancels pending and approved requests.'}
      {' '}{maintenance ? 'Maintenance is active.' : 'Maintenance pauses nonessential work and keeps alerts available.'}</small>
    {error && <p role="alert">{error}</p>}
  </section>;
}

function DefenderControls({stopped, refresh}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function change() {
    if (stopped && !window.confirm('Allow Koios to run scheduled Defender scans again?')) return;
    setBusy(true);
    setError('');
    try {
      await api('defender-control', {method:'POST', body:JSON.stringify({action:stopped ? 'resume' : 'stop'})});
      await refresh();
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }
  return <section className="panel" aria-label="Defender scan controls">
    <div className="panel-heading"><h2>Koios scans</h2>
      <button disabled={busy} onClick={change}>{stopped ? 'Resume scans' : 'Emergency stop'}</button>
    </div>
    <p>{stopped ? 'Wait for active scans to exit before resuming.' :
      'Stop current and scheduled Koios scans. Windows real-time protection stays unchanged.'}</p>
    {error && <p role="alert">{error}</p>}
  </section>;
}

function App() {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [selected, setSelected] = useState(null);
  useEffect(() => { if (selected) document.querySelector('.detail')?.scrollIntoView(); }, [selected?.id]);
  const [tab, setTab] = useState('scans');
  const [loading, setLoading] = useState(false);
  const reviewQuery = useRef({state:'all', number:1});
  const sequence = useRef(0);
  async function refresh() {
    const current = ++sequence.current;
    const {state, number} = reviewQuery.current;
    setLoading(true);
    try {
      const [status, reports, reviews, audit, holds, alerts, jobs] = await Promise.all(['status','reports',`review-page?state=${state}&page=${number}`,'audit','holds','alerts','jobs'].map(path => api(path)));
      if (sequence.current !== current) return;
      reviewQuery.current = {state:reviews.state, number:reviews.number};
      setData({status, reports, reviews, audit, holds, alerts, jobs}); setError('');
    } catch (e) { if (sequence.current === current) setError(e.message); }
    finally { if (sequence.current === current) setLoading(false); }
  }
  function reviewPage(state, number) {
    setSelected(null);
    reviewQuery.current = {state, number};
    refresh();
  }
  useEffect(() => { refresh(); if (initialReportId) inspect(initialReportId); const timer = setInterval(refresh, 30000); return () => clearInterval(timer); }, []);
  async function inspect(id) {
    try { setSelected(await api('reports/' + encodeURIComponent(id))); setError(''); return true; }
    catch (e) { setError(e.message); return false; }
  }
  async function assessFinding(finding, label, revision) {
    const report_id = selected.id;
    const result = await api('finding-label', {method:'POST', body:JSON.stringify({report_id, finding, label, revision})});
    setSelected(current => current?.id === report_id ?
      {...current, finding_labels:{...current.finding_labels, [finding]:result}} : current);
    await refresh();
  }
  async function chooseAlert(id, action) {
    try { await api('alerts/' + encodeURIComponent(id), {method:'POST', body:JSON.stringify({action, minutes:15})}); await refresh(); }
    catch (e) { setError(e.message); }
  }
  const urgent = data?.reports.filter(r => r.severity === 'urgent').length || 0;
  const pending = data?.reviews.outstanding || 0;
  return <div className="layout">
    <aside><a className="brand" href="/">K<span>KOIOS<br/><small>SENTINEL</small></span></a>
      <div className="nav-label">YOUR DEVICE</div>
      <nav aria-label="Main navigation">{[['scans','Report history'],['reviews','Review queue'],['audit','Activity log'],['devices','Devices'],['ask','Ask Koios'],...(data?.jobs.pilot ? [['pilot','Daily pilot']] : [])].map(([key,label]) =>
        <button key={key} className={tab === key ? 'active' : ''} onClick={() => {setTab(key);setSelected(null);}}>{label}{key === 'reviews' && <span>{pending}</span>}</button>)}</nav>
      <div className="aside-note"><span className="dot"/> LOCAL OBSERVATION<p>Your files stay on this device. {data?.status.cloud_review_enabled ? 'Redacted reviews use your Codex login.' : 'Cloud review is disabled.'}</p></div>
    </aside>
    <main>
      <header><div><p className="eyebrow">DEVICE SECURITY / OVERVIEW</p><h1>{tab === 'ask' ? 'Ask Koios' : tab === 'devices' ? 'Device check-ins' : tab === 'scans' ? 'Know what was checked.' : tab === 'reviews' ? 'Evidence before action.' : tab === 'pilot' ? 'Daily scan coverage' : 'A record of every decision.'}</h1><p className="subtitle">{tab === 'ask' ? 'Local answers and read-only previews' : tab === 'devices' ? 'Offline snapshots · No remote controls' : tab === 'scans' ? 'Coverage, findings, and uncertainty — in one place.' : 'Observation mode keeps changes under your control.'}</p></div><button className="refresh" onClick={refresh} disabled={loading}>{loading ? 'Refreshing…' : 'Refresh'}</button></header>
      {error && <div role="alert" className="error">{error}{data && ' · Displaying previously loaded data.'}</div>}
      {tab === 'devices' && data && <Devices api={api} refreshed={data}/>}
      {tab === 'ask' && data && <Ask data={data} api={api} inspect={inspect} clearReport={() => setSelected(null)}/>}
      {tab !== 'devices' && tab !== 'ask' && <>
      {(data?.status.emergency_stop || data?.status.maintenance_mode) && <div className="notice">{data.status.emergency_stop ? 'Emergency stop is active.' : 'Maintenance mode is active.'} New scans are paused. Existing reports remain available.</div>}
      {tab === 'scans' && data?.status.scan_control && <ScanControls status={data.status} refresh={refresh} service={data.jobs.pilot?.service}/>}
      {data?.status.pause_ids && <ObservationControls status={data.status} refresh={refresh}/>}
      {data?.status.defender_controls && <DefenderControls stopped={data.status.emergency_stop} refresh={refresh}/>}
      <section className="metrics" aria-label="Overview">
        <div><span>OPERATING MODE</span><strong>Observation</strong><small>No automated changes</small></div>
        <div><span>URGENT REPORTS</span><strong className={urgent ? 'danger-text' : ''}>{urgent}</strong><small>Among the latest 100 reports</small></div>
        <div><span>AWAITING REVIEW</span><strong>{pending}</strong><small>{data?.status.cloud_review_enabled ? 'Pending or waiting to retry' : 'Stored locally until configured'}</small></div>
      </section>
      {tab === 'scans' && data?.status.software_review &&
        <SoftwareReview item={data.status.software_review} inspect={inspect}/>}
      {tab === 'scans' && data?.status.diagnostics_available && <Discovery disabled={data.status.emergency_stop} onReport={async id => {await refresh(); await inspect(id);}}/>}
      {tab === 'scans' && data?.jobs.integrity_watchers?.length > 0 &&
        <section className="panel" aria-label="Integrity watchers"><div className="panel-heading"><h2>Integrity watchers</h2></div>
          {data.jobs.integrity_watchers.map(w => <div className="queue-row" key={w.baseline_id}>
            <div><strong>Baseline {w.baseline_id.slice(0,8)}</strong>
            <p>Last update {date(w.updated)} · Check interval {w.interval_seconds}s</p>
            {w.state === 'suspected_stall' && <small>Progress is overdue. Check the watcher service.</small>}
            {w.state === 'polling' && <small>Some file notifications are unavailable. Periodic checks continue.</small>}</div>
            <Badge value={w.state}/></div>)}
        </section>}
      {data?.jobs.jobs.length > 0 && <section className="panel" aria-label="Scheduled scans"><div className="panel-heading"><h2>Scheduled work</h2><span>Local observation</span></div>
        {data.jobs.jobs.map(job => <div className="queue-row" key={job.name}><div><strong>{job.name === 'weekly_update_plan' ? 'Weekly update planning' : 'Weekly filesystem scan'}</strong><p>{job.enabled ? 'Due: ' + date(job.next_due) : 'Schedule disabled'}{job.reason && ' · ' + job.reason.replaceAll('_', ' ')}</p><small>{job.name === 'weekly_update_plan' ?
          'Checks selected updates after ten idle minutes. See Activity log for results. No installation.' :
          'Runs on verified external power with load and memory checks.'} Deferred work remains due.</small></div><Badge value={job.enabled ? job.state : 'disabled'}/></div>)}
      </section>}
      {data?.alerts.length > 0 && <section className="panel" aria-label="Active alerts"><div className="panel-heading"><h2>Alerts</h2><span>{data.alerts.length} to review</span></div>
        {data.alerts.map(alert => <div className="queue-row" key={alert.id}><div><strong>{({integrity_change:'File integrity needs review', urgent_finding:'Urgent finding', rootcheck:'Rootcheck evidence', scan_failed:'Scan failed after retry', monthly_review:'Monthly review ready'})[alert.kind] || 'Report needs review'}</strong><p>{alert.state === 'snoozed' ? 'Reminder after ' + date(alert.due_at) : alert.last_error ? 'Desktop delivery: ' + alert.last_error.replaceAll('_', ' ') : 'Review the local evidence before taking action.'}</p></div>
          <Badge value={alert.state}/><div className="alert-actions"><button onClick={async () => {if(await inspect(alert.report_id)) await chooseAlert(alert.id, 'details');}}>View details</button><button onClick={() => chooseAlert(alert.id, 'snooze')}>Remind me later</button><button onClick={() => chooseAlert(alert.id, 'dismiss')}>Dismiss</button></div></div>)}
      </section>}
      {data?.holds.length > 0 && <section className="panel" aria-label="Preserved evidence"><div className="panel-heading"><h2>Preserved evidence</h2><span>{data.holds.length} reports on hold</span></div>
        <p className="panel-copy">Suspected rootkit indicators need review from a trusted environment. These reports stay local beyond normal retention until you release the hold. An indicator is not confirmation of compromise.</p>
        {data.holds.map(hold => <div className="queue-row" key={hold.report.id}><div><strong>Rootcheck evidence</strong><p>{date(hold.report.started_at)} · {hold.report.finding_count} findings</p></div><Badge value="urgent"/><button onClick={() => inspect(hold.report.id)}>Review evidence</button></div>)}
      </section>}
      </>}
      {!data && !error && <Empty>Loading local reports…</Empty>}
      {tab === 'scans' && data && <section className="panel"><div className="panel-heading"><h2>Report history</h2><span>Latest {data.reports.length} reports</span></div>
        {!data.reports.length ? <Empty>No reports yet. Run <code>koios-sentinel scan ~/Downloads</code> to create your first report.</Empty> :
        <div className="table-wrap"><table><thead><tr><th>Started</th><th>Coverage</th><th>Items checked</th><th>Findings</th><th>Signatures</th><th/></tr></thead><tbody>{data.reports.map(r => <tr key={r.id}>
          <td>{date(r.started_at)}<small>{eventNames[r.event_type] || r.event_type}</small></td><td><Badge value={r.status}/></td><td>{r.coverage?.checked ?? r.files_scanned} / {r.coverage?.discovered ?? r.files_discovered}<small>{r.skipped_count} coverage gaps</small></td><td><Badge value={r.severity}/><small>{r.finding_count} findings</small></td><td>{!['scan','defender'].includes(r.event_type) ? 'Not applicable' : r.signature_age_hours == null ? 'Age unknown' : r.signature_age_hours.toFixed(1) + 'h old'}{r.signature_stale && <small className="danger-text">Older than 48 hours</small>}</td><td><button onClick={() => inspect(r.id)}>Details <span aria-hidden="true">↗</span></button></td>
        </tr>)}</tbody></table></div>}
      </section>}
      {tab === 'reviews' && data && <section className="panel"><div className="panel-heading"><h2>Review queue</h2><span>{data.status.cloud_review_enabled ? 'Codex subscription reviews enabled' : 'Cloud connection disabled'}</span></div><p className="panel-copy">Reports are queued locally. A pending review does not delay local findings or authorize any action.</p>
        <div className="record-controls">
          <select aria-label="Review status" disabled={loading} value={data.reviews.state} onChange={e => reviewPage(e.target.value,1)}>
            {['all','pending','reviewing','failed','reviewed'].map(state => <option key={state} value={state}>{state[0].toUpperCase()+state.slice(1)} ({data.reviews.counts[state]})</option>)}
          </select>
          <button disabled={loading || data.reviews.number <= 1} onClick={() => reviewPage(data.reviews.state,data.reviews.number-1)}>Previous</button>
          <span>Page {data.reviews.number} of {data.reviews.pages}</span>
          <button disabled={loading || data.reviews.number >= data.reviews.pages} onClick={() => reviewPage(data.reviews.state,data.reviews.number+1)}>Next</button>
        </div>
        {!data.reviews.items.length ? <Empty>No reports match this status.</Empty> : data.reviews.items.map(r => <div className="queue-row" key={r.report_id}><div><strong>{eventNames[r.event_type] || r.event_type}</strong><small>{date(r.started_at)}</small><code>{r.report_id}</code>{r.result ? <ReviewResult result={r.result}/> : <p>{r.state === 'reviewing' ? 'Review in progress.' : r.last_error ? 'Review failed: ' + r.last_error.replaceAll('_', ' ') + '.' : data.status.cloud_review_enabled ? 'Waiting for the next review run.' : 'Waiting for owner-configured cloud review.'}</p>}{r.next_attempt_at && <p>Eligible to retry: {date(r.next_attempt_at)}</p>}{r.attempts > 0 && <small>{r.attempts} attempt{r.attempts === 1 ? '' : 's'}</small>}</div><Badge value={r.state}/><button onClick={() => inspect(r.report_id)}>View report</button></div>)}
      </section>}
      {tab === 'pilot' && data?.jobs.pilot && <Pilot pilot={data.jobs.pilot} inspect={async id => {
        if (await inspect(id)) requestAnimationFrame(() => document.querySelector('.detail')?.scrollIntoView());
      }}/>}
      {tab === 'audit' && data?.jobs.weekly_plan &&
        <WeeklyPlan key={data.jobs.weekly_plan.sequence} plan={data.jobs.weekly_plan} api={api}/>}
      {tab === 'audit' && data?.status.pause_ids && <Requests api={api} refresh={refresh} audit={data.audit}/>}
      {tab === 'audit' && data?.status.pause_ids && <ReviewedUpdates api={api} refresh={refresh} audit={data.audit} paused={data.status.emergency_stop || data.status.maintenance_mode}/> }
      {tab === 'audit' && data && <section className="panel"><div className="panel-heading"><h2>Activity log</h2><span>Local proposals and decisions</span></div>{!data.audit.length ? <Empty>No actions or control changes recorded.</Empty> : data.audit.map(a => <div className="audit-row" key={a.sequence}><time>{date(a.time)}</time><strong>{a.event.replaceAll('_',' ')}</strong><details><summary>Evidence</summary><pre>{JSON.stringify(a.details, null, 2)}</pre></details></div>)}</section>}
      {selected && <section className="panel detail" aria-label="Report details"><div className="panel-heading"><h2>Report details</h2><button onClick={() => setSelected(null)}>Close</button></div><Badge value={selected.status}/><p>{eventNames[selected.event_type] || selected.event_type}</p><p>Selected scope: {selected.scope.join(', ')}</p>{selected.limitations?.map((text,i) => <p key={i} className="notice">{text}</p>)}{selected.event_type === 'inventory' && <Inventory key={selected.id} report={selected} api={api} stopped={data?.status.emergency_stop}/>}
      {selected.event_type === 'vault_recovery' && <section aria-label="File move evidence">
        <h3>File move recovery</h3>
        <p>Outcome · {selected.move.phase.replaceAll('_',' ')}</p>
        <p>Source · <code>{selected.source}</code></p>
        <p>Destination · <code>{selected.destination}</code></p>
        {selected.move.source_mode && <p>Verified source permissions · <code>{selected.move.source_mode}</code></p>}
      </section>}
      {selected.event_type === 'health' && <Health key={selected.id} readings={selected.readings}/>}
            {selected.event_type === 'incident' && <IncidentEvidence key={selected.id} report={selected} disabled={data?.status.emergency_stop} onReport={async id => {await refresh(); await inspect(id);}}/>}
      {selected.related && <section aria-label="Incident timeline"><h3>Incident history</h3>
        {selected.dependency && <p>Shared dependency: {selected.dependency}</p>}
        {selected.related.map(item => <div className="queue-row" key={item.id}><strong>{item.app}{item.recheck && ' · Recheck'}</strong><span>{date(item.observed)}</span>
          <button disabled={item.id === selected.id} onClick={() => inspect(item.id)}>{item.id === selected.id ? 'Selected' : 'View evidence'}</button></div>)}
      </section>}
      <h3>Findings ({selected.findings.length})</h3>{selected.observations && <section aria-label="Configuration evidence">{Object.entries(selected.observations).map(([name, evidence]) => <div key={name}><h3>{name}</h3><Badge value={evidence.status}/>{evidence.limitations.map((text,i) => <p key={i}>{text}</p>)}</div>)}</section>}
      {selected.finding_labels && selected.findings.length > 0 && <p>These local labels do not change scan evidence, suppress alerts or authorize file moves.</p>}
      {selected.findings.map((f,i) => <div key={selected.id+'-'+i}><p className="danger-text">{f.path && <><code>{f.path}</code> — </>}{f.signature || f.summary}</p>
        {selected.finding_labels && <FindingLabel number={i+1} assessment={selected.finding_labels[i+1]} onSave={assessFinding}/>}
      </div>)}
      {selected.event_type === 'scan' ? <ScanGaps key={selected.id} gaps={selected.skipped}/> : <><h3>Coverage gaps ({selected.skipped.length})</h3>{selected.skipped.map((s,i) => <p key={i}><code>{s.path}</code> — {s.reason}</p>)}</>}
      {selected.errors.length > 0 && <><h3>Collection errors</h3>{selected.errors.map((e,i) => <p key={i}>{e}</p>)}</>}<details><summary>Full local report</summary><pre>{JSON.stringify(selected,null,2)}</pre></details></section>}
      <footer><span className="dot"/> Built for local evidence. A completed scan is not a guarantee of safety.</footer>
    </main>
  </div>;
}
createRoot(document.getElementById('root')).render(<App/>);
