import React, {useState, useRef} from 'react';

const states = {
  review_required: 'Needs review', updater_unverified: 'Updater unverified',
  flatpak_no_offer: 'No Flatpak offer returned',
  snap_no_offer: 'No Snap offer returned', update_unknown: 'Update status unknown', no_cached_offer: 'No cached offer'
};

export function Records({title, columns, rows}) {
  const [page, setPage] = useState(0);
  const start = page * 25;
  return <section className="records" aria-label={title}>
    <h3>{title} ({rows.length})</h3>
    {rows.length ? <div className="table-wrap"><table aria-label={title}>
      <thead><tr>{columns.map(label => <th key={label}>{label}</th>)}</tr></thead>
      <tbody>{rows.slice(start, start + 25).map((row, i) => <tr key={start+i}>
        {row.map((value, j) => <td key={j}>{value ?? 'Unavailable'}</td>)}
      </tr>)}</tbody>
    </table></div> : <p>{title === 'Packages' ? 'No packages match these filters.' : 'No readings available.'}</p>}
    {rows.length > 25 && <div className="record-controls">
      <button disabled={!page} onClick={() => setPage(page-1)}>Previous</button>
      <span>{start+1}–{Math.min(start+25, rows.length)} of {rows.length}</span>
      <button disabled={start+25 >= rows.length} onClick={() => setPage(page+1)}>Next</button>
    </div>}
  </section>;
}

function OfferOutcomes({outcomes}) {
  const version = (value, revision) => revision ? value + ' (rev ' + revision + ')' : value;
  const result = row => row.branch && row.state === 'matched' && row.offered?.length !== 64
    ? 'prefix_match' : row.state;
  return <section aria-label="Previous offers">
    <h3>Previous offers</h3>
    <p>Matches compare APT versions, Snap revisions and full Flatpak commit IDs.
      Prefix matches are listed separately. These checks cannot establish who installed
      the software or whether it works.</p>
    {Object.entries(outcomes).map(([source, group]) => <div key={source}>
      <p>Offered {new Date(group.previous).toLocaleString()} · {group.rows.filter(row =>
        result(row) === 'matched').length} of {group.rows.length} matched</p>
      <Records title={source === 'apt' ? 'APT version checks' : source === 'snap' ? 'Snap version checks' :
          'Flatpak ' + source.slice(8) + ' commits'}
        columns={['Package','Offered','Installed','Result']}
        rows={group.rows.map(row => [row.branch ? [row.name, row.architecture, row.branch, row.origin].join(' · ') :
          row.architecture ? row.name + ':' + row.architecture : row.name,
          version(row.offered, row.offered_revision), version(row.installed, row.installed_revision),
          result(row).replaceAll('_',' ')])}/>
    </div>)}
  </section>;
}

export function Inventory({report, api, stopped}) {
  const [preview, setPreview] = useState(null);
  const [pending, setPending] = useState('');
  const [error, setError] = useState('');
  const result = useRef(null);
  const [definitionMode, setDefinitionMode] = useState(false);
  async function simulate(name, flatpak) {
    setDefinitionMode(!name);
    if (name) result.current.scrollIntoView({block:"start"});
    setPending(name || "ClamAV definitions");
    setError('');
    setPreview(null);
    try {
      const endpoint = flatpak ? 'flatpak-preview' : name ? 'update-preview' : 'definition-preview';
      const scope = flatpak ? {ref:flatpak.flatpak_ref, installation:flatpak.installation} : {package:name};
      setPreview(await api(endpoint, {method:'POST', body:JSON.stringify({report_id:report.id, ...scope})}));
    } catch (e) { setError(e.message); }
    finally { setPending(''); }
  }
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState(report.package_counts.review_required ? 'review_required' : '');
  const rows = Object.entries(report.packages).flatMap(([source, packages]) => packages
    .filter(p => (!filter || p.state === filter || (filter === 'changed' && p.changed_offer)) && p.name.toLowerCase().includes(query.trim().toLowerCase()))
    .map(p => [p.name, source === 'flatpak' ? [source, p.installation, p.origin].filter(Boolean).join(' · ') : source,
      p.arch ? [p.arch, p.branch].join(' / ') : p.architecture || p.branch || p.revision, p.version,
      p.candidate_revision ? p.candidate + ' (rev ' + p.candidate_revision + ')' : p.candidate_commit || p.candidate, states[p.state], p.classification, p.restart,
      source === 'flatpak' && p.flatpak_ref && p.state === 'review_required' ?
        <button disabled={!!pending || stopped} aria-label={'Preview Flatpak ' + p.name}
          onClick={() => simulate(p.name, p)}>Preview</button> :
      source === 'apt' && p.state === 'review_required' ?
        <button disabled={!!pending || stopped} aria-label={'Preview ' + p.name} onClick={() => simulate(p.name)}>Preview</button> : '—']));
  return <section aria-label="Software evidence">
    <section aria-label="ClamAV definitions">
      <h3>ClamAV definitions</h3>
      {report.definitions && <code>{report.definitions.version}</code>}
      <p>{report.definitions?.age_hours == null ? 'Definition age unknown.' :
        report.definitions.age_hours.toFixed(1) + ' hours old at collection.'}
        {report.definitions?.stale && <strong className="danger-text"> Older than 48 hours. Review a refresh.</strong>}</p>
      {report.definitions && <button disabled={!!pending || stopped} onClick={() => simulate()}>
        Review definition refresh</button>}
      {definitionMode && pending && <p role="status">Checking local definitions…</p>}
      {definitionMode && error && <p role="alert">{error}</p>}
      {preview?.freshclam && <DefinitionReview preview={preview} api={api} close={() => setPreview(null)}/>}
    </section>
    {report.offer_outcomes && <OfferOutcomes outcomes={report.offer_outcomes}/>}
    {report.snap_changes && <section aria-label="Snap history">
      <h3>Snap history</h3>
      <p>These changes come from snapd. Later attempts may have resolved earlier errors.
        {report.snap_offer_count == null ? 'Update availability remains unknown.' :
          'Snap offers for review · ' + report.snap_offer_count}</p>
      <Records title="Snap changes" columns={['ID','Change','Status','Started','Finished']}
        rows={report.snap_changes.map(c => [c.id,c.kind,c.status,new Date(c.started).toLocaleString(),
          c.ready ? new Date(c.ready).toLocaleString() : 'Pending'])}/>
    </section>}
    {report.dpkg_issues == null ? <p>Debian package configuration was not verified.</p> :
      report.dpkg_issues.length > 0 ? <section className="notice">
        <p>Package configuration is incomplete. If an update is running, let it finish and collect a fresh inventory.</p>
        <Records title="Debian packages needing review" columns={['Package','Version','State','Reinstallation required']}
          rows={report.dpkg_issues.map(p => [p.name,p.version,p.state,p.reinstall_required ? 'Yes' : 'No'])}/>
      </section> : <p>No incomplete Debian package states were reported.</p>}
    <h3>{report.package_counts.installed} packages recorded</h3>
    <p>{report.restart === 'requested' ? 'A system reboot was requested.' : 'System restart requirements are unknown.'}</p>
    <div className="record-controls">
      <input type="search" aria-label="Search packages" placeholder="Search packages" value={query} onChange={e => setQuery(e.target.value)}/>
      <select aria-label="Update status" value={filter} onChange={e => setFilter(e.target.value)}>
        <option value="">All packages</option>
        {report.offer_comparison && <option value="changed">New or changed offers ({report.offer_comparison.changed})</option>}
        {Object.entries(states).filter(([key]) => report.package_counts[key] != null).map(([key, label]) => <option key={key} value={key}>{label} ({report.package_counts[key]})</option>)}
      </select>
    </div>
    <div ref={result}/>
    {!definitionMode && pending && <p role="status">Simulating {pending}…</p>}
    {!definitionMode && error && <p role="alert">{error}</p>}
    {preview && !preview.freshclam && <UpdateReview preview={preview} api={api} close={() => setPreview(null)}/>}
    <Records key={filter+'|'+query} title="Packages" rows={rows}
      columns={['Package','Source','Arch / branch / revision','Installed','Candidate','Status','Classification','Restart','Simulation']}/>
  </section>;
}

const bytes = n => n == null ? null : n < 1024 ? n+' B' : n < 1048576 ? (n/1024).toFixed(1)+' KiB' : (n/1048576).toFixed(1)+' MiB';
const trend = (row, unit) => row.delta == null ? 'Insufficient history' :
  (row.delta > 0 ? '+' : '') + row.delta + unit + ' vs median of ' + row.prior_samples;

export function Health({readings}) {
  const [sort, setSort] = useState('cpu_pct');
  const apps = Object.entries(readings.applications).sort(([,a],[,b]) => (b[sort] ?? -1) - (a[sort] ?? -1));
  return <section aria-label="Health evidence">
    <Records title="Temperature" columns={['Sensor','Current','Critical threshold','Change']}
      rows={Object.entries(readings.temperature).map(([name,r]) =>
        [name, r.celsius+' °C', r.critical_celsius == null ? null : r.critical_celsius+' °C', trend(r,' °C')])}/>
    <Records title="Battery" columns={['Battery','Capacity vs design','Cycles','Change']}
      rows={Object.entries(readings.battery).map(([name,r]) =>
        [name, r.capacity_vs_design_pct+'%', r.cycles, trend(r,' percentage points')])}/>
    <Records title="Drive health" columns={['Device','SMART result']}
      rows={Object.entries(readings.drives).map(([name,r]) => [name, r.passed ? 'Passed' : 'Failed'])}/>
    <div className="record-controls"><label>Sort applications by <select value={sort} onChange={e => setSort(e.target.value)}>
      <option value="cpu_pct">CPU</option><option value="rss_bytes">Memory</option>
      <option value="read_bytes">Disk read</option><option value="write_bytes">Disk written</option>
    </select></label></div>
    <Records key={sort} title="Applications" columns={['Process name','CPU','Memory (RSS)','Disk read','Disk written']}
      rows={apps.map(([name,r]) => [name, r.cpu_pct+'%', bytes(r.rss_bytes), bytes(r.read_bytes), bytes(r.write_bytes)])}/>
  </section>;
}

function assessmentSummary({possible_false_alarms: alarms, concerns, unreviewed}) {
  return alarms+' possible false alarm'+(alarms === 1 ? '' : 's')+' · '+
    concerns+' security concern'+(concerns === 1 ? '' : 's')+' · '+unreviewed+' unreviewed';
}

export function Pilot({pilot, inspect}) {
  const days = Object.entries(pilot.days).reverse();
  const service = pilot.service;
  const runningDay = service?.state === 'running' ? service.started?.slice(0,10) : null;
  return <section className="panel" aria-label="Daily pilot evidence">
    <div className="panel-heading"><h2>{pilot.observed_days} of 7 days with a usable scan</h2></div>
    <p>New entries require a timer trigger. Scan now does not count. A partial scan counts if the final attempt checked files and was not deferred.
      Retries stay with the day the run began.</p>
    <p>These results do not enable automatic changes.</p>
    {service === null && <p>Daily service status unavailable.</p>}
    {service && <section className="notice" aria-label="Daily service">
      <h3>Daily service · {service.state}</h3>
      {service.state === 'running' && <>
        <p>{service.started ? 'Started ' + new Date(service.started).toLocaleString() + '. ' : ''}
          Coverage will be assessed when a report is saved.</p>
        <p>CPU time {service.cpu_nsec == null ? 'unknown' : (service.cpu_nsec/1e9).toFixed(1)+'s'} · Current memory {bytes(service.memory_bytes)}</p>
      </>}
      <p>Timer · {service.timer}{service.next_due && ' · Next activation ' + new Date(service.next_due).toLocaleString()}</p>
    </section>}
    <section aria-label="Missed-run catch-up">
      <h3>Missed-run catch-up</h3>
      {pilot.catch_up_verification ? <>
        <p>Isolated manager restart verified · {new Date(pilot.catch_up_verification.recorded_at).toLocaleString()}</p>
        <p>One scan started {pilot.catch_up_verification.delay_seconds}s after restart. The next restart produced no duplicate.</p>
        <small>The test used a disposable timer and one file. It does not confirm a catch-up on this device’s daily schedule.</small>
      </> : <p>No verified manager restart test on record.</p>}
    </section>
    <section aria-label="Recovery drills">
      <h3>Recovery drills</h3>
      {pilot.recovery ? <>
        <p>Latest run · {pilot.recovery.state} · {new Date(pilot.recovery.started_at).toLocaleString()}</p>
        {Object.entries({file:'File restoration', package:'Debian package rollback', definitions:'ClamAV database rollback'}).map(([key, title]) => {
          const check = pilot.recovery.checks[key];
          return <div className="queue-row" key={key}>
            <strong>{title}</strong><span>{check.state.replaceAll('_',' ')}
            {check.seconds != null && ' · '+check.seconds+'s'}{check.error && ' · '+check.error}</span>
          </div>;
        })}
        <p>These checks use disposable copies. They cannot verify recovery of live system changes.</p>
      </> : <p>No recorded recovery drills.</p>}
      <small>Run <code>koios-sentinel pilot-drill</code> locally to test file, package and definition recovery.</small>
    </section>
    {pilot.finding_totals && <section aria-label="Pilot assessments">
      <h3>Finding assessments</h3>
      <p>{assessmentSummary(pilot.finding_totals)}</p>
      <small>Counts include each detection across all attempts. Open a scan to label its findings.</small>
    </section>}
    {days.map(([day, runs]) => <section className="pilot-day" key={day} aria-label={day}>
      <h3><time dateTime={day}>{day}</time> · {runningDay === day && pilot.without_usable_scan.includes(day) ? 'Scan in progress' :
        !runs.length ? 'No daily report' :
        pilot.without_usable_scan.includes(day) ? 'No usable scan' : 'Observed'}</h3>
      {runs.map((attempts, index) => <div key={attempts[0].id}>
        {attempts.map((a,i) => <div className="pilot-attempt" key={a.id}>
          <div><strong>Run {index+1} · {i ? 'Retry' : 'First attempt'} · {a.deferred ? 'Deferred' : a.status}</strong>
            {a.timer_confirmed === false && <small>Earlier service report · timer trigger was not recorded</small>}
            <p>{a.checked} / {a.discovered} files checked · {a.gaps} gaps · {a.errors} errors · {a.findings} findings</p>
            {a.gaps > 0 && a.gap_counts && <small>{Object.entries(a.gap_counts)
              .map(([reason, count]) => reason + ' ' + count).join(' · ')}</small>}
            {a.findings > 0 && <small>{assessmentSummary(a)}</small>}
            <small>Definitions {a.signature_age_hours == null ? 'of unknown age' : a.signature_age_hours + 'h old'} · {a.duration_seconds}s elapsed</small>
            <small>Service CPU {a.usage?.cpu_usec == null ? 'unknown' : (a.usage.cpu_usec / 1e6).toFixed(2) + 's'} · Peak memory {a.usage?.memory_peak_bytes == null ? 'unknown' : (a.usage.memory_peak_bytes / 1048576).toFixed(1) + ' MiB'}</small>
          </div>
          <button onClick={() => inspect(a.id)}>Open scan</button>
        </div>)}
      </div>)}
    </section>)}
  </section>;
}

export function gapCategory(reason) {
  if (/^Heuristics\.Limits\.Exceeded/.test(reason)) return 'Scanner limits';
  if (/permission denied|access denied|operation not permitted/i.test(reason)) return 'Access denied';
  if (/^(symlink excluded|special file excluded|excluded mount|unsupported filename|unsupported newline)/i.test(reason)) return 'Excluded or unsupported';
  if (/^Heuristics\.Encrypted/.test(reason)) return 'Encrypted';
  if (/^(no scan result|scanner did not complete|enumeration stopped)/.test(reason)) return 'Missing results';
  return 'Other';
}

export function ScanGaps({gaps}) {
  const [category, setCategory] = useState('');
  const [query, setQuery] = useState('');
  const counts = new Map();
  const term = query.trim().toLowerCase();
  const rows = [];
  for (const {path, reason} of gaps) {
    const group = gapCategory(reason);
    counts.set(group, (counts.get(group) || 0) + 1);
    if ((!category || category === group) && (!term || path?.toLowerCase().includes(term))) {
      rows.push([path, reason]);
    }
  }
  return <>
    <h3>Coverage gaps ({gaps.length})</h3>
    {!!gaps.length && <>
      <p>Gaps can include directories and special files excluded before the scanner counted files.</p>
      <div className="record-controls">
        <input type="search" aria-label="Search skipped paths" placeholder="Search skipped paths"
          value={query} onChange={e => setQuery(e.target.value)}/>
        <select aria-label="Gap reason" value={category} onChange={e => setCategory(e.target.value)}>
          <option value="">All reasons ({gaps.length})</option>
          {Array.from(counts, ([group, count]) =>
            <option key={group} value={group}>{group} ({count})</option>)}
        </select>
      </div>
      {rows.length ? <Records key={category+'|'+query} title="Skipped entries"
        columns={['Path', 'Reported reason']} rows={rows}/> : <p>No skipped paths match these filters.</p>}
    </>}
  </>;
}

function QueueReview({preview, api}) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  if ((!preview.report_id && !preview.sequence) || !preview.fingerprint) return null;
  async function queue() {
    setBusy(true);
    setError('');
    const body = {report_id:preview.report_id, sequence:preview.sequence, fingerprint:preview.fingerprint};
    const flatpak = preview.action.parameters.adapter === 'flatpak_review';
    if (preview.sequence) body.package = preview.scope;
    else if (flatpak) {
      body.ref = preview.action.target;
      body.installation = preview.action.parameters.installation;
    } else if (!preview.freshclam) body.package = preview.action.target;
    try {
      setResult(await api(preview.sequence ? 'weekly-request' : flatpak ? 'flatpak-request' : 'update-request', {method:'POST',body:JSON.stringify(body)}));
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }
  return <div>
    {result ? <p role="status">Queued for review until {new Date(result.expires_at).toLocaleString()}. See Activity log → Open requests.</p> :
      <button disabled={busy} onClick={queue}>{busy ? 'Rechecking…' : 'Queue for review'}</button>}
    <p>Queueing does not approve or install anything.</p>
    {error && <p role="alert">{error}</p>}
  </div>;
}

export function DefinitionReview({preview, close, api}) {
  const {freshclam, action, holds} = preview;
  const info = action.parameters;
  return <section aria-label="Definition refresh review" className="notice">
    <h3>{action.target}</h3>
    <p>Installed version verified locally · {info.urgency}</p>
    <p>FreshClam service · {freshclam.state ?? 'unknown'} · Startup {freshclam.startup ?? 'unknown'}</p>
    <p>FreshClam timer · {freshclam.timer?.state ?? 'unknown'} · Startup {freshclam.timer?.startup ?? 'unknown'}</p>
    <p>Last one-shot update · {freshclam.job?.result ? freshclam.job.result + ' · ' + freshclam.job.exited : 'unknown'}</p>
    <p>Available version {info.candidate}. No download was attempted.</p>
    <p>{info.risk} {info.restart} {info.recovery}</p>
    <p>Refreshing requires owner approval and fresh system authentication.</p>
    <ul>{holds.map(hold => <li key={hold}>{hold}</li>)}</ul>
    <QueueReview key={preview.fingerprint} preview={preview} api={api}/>
    <button onClick={close}>Close review</button>
  </section>;
}

export function UpdateReview({preview, close, api}) {
  const info = preview.action.parameters;
  if (info.adapter === 'flatpak_review') return <section aria-label="Flatpak preview" className="notice">
    <h3>{preview.action.target}</h3>
    <p>{info.installation} installation · {info.origin} · Unclassified · Urgency and restart needs unknown</p>
    <p>Installed commit <code>{info.changes[0].installed}</code></p>
    <p>Offered commit <code>{info.changes[0].candidate}</code></p>
    <p>{info.recovery}</p>
    {preview.action.requires_elevation && <p>System changes require fresh administrator authentication.</p>}
    <QueueReview key={preview.fingerprint} preview={preview} api={api}/>
    <button onClick={close}>Close preview</button>
  </section>;
  return <section aria-label="Update preview" className="notice">
      <h3>Simulated upgrade for {preview.action.target}</h3>
      <p>No packages were changed. Installation would require owner approval and fresh system authentication.</p>
      <p>Urgency: {preview.action.parameters.urgency} · Restart: {preview.action.parameters.restart}</p>
      <p>{preview.action.parameters.recovery}</p>
      <Records title="Proposed changes" columns={['Package','Installed','Candidate','Source','Classification','Prior archive']}
        rows={preview.action.parameters.changes.map(c => [c.package,c.installed ?? 'New package',c.candidate,c.source,c.classification,
          c.installed == null ? 'Not applicable' : c.archive?.state === 'matched' ?
            <details><summary>Matched ({c.archive.architecture})</summary><code>{c.archive.sha256}</code></details> :
            c.archive?.state === 'missing' ? 'Missing' : 'Unverified'])}/>
      <QueueReview key={preview.fingerprint} preview={preview} api={api}/>
      <button onClick={close}>Close preview</button>
    </section>;
}

export function FindingLabel({number, assessment, onSave}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function change(event) {
    const label = event.target.value;
    setBusy(true);
    setError('');
    try { await onSave(number, label, assessment?.revision ?? 0); }
    catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }
  return <>
    <label className="record-controls">Local assessment for finding {number}
      <select value={assessment?.label ?? 'unreviewed'} disabled={busy} onChange={change}>
        <option value="unreviewed">Unreviewed</option>
        <option value="possible_false_alarm">Possible false alarm</option>
        <option value="concern">Security concern</option>
      </select>
    </label>
    {error && <p role="alert">{error}</p>}
  </>;
}


export function WeeklyPlan({plan, api}) {
  const [selected, setSelected] = useState(null);
  return <section className="panel" aria-label="Weekly update plan">
    <div className="panel-heading"><h2>Weekly update plan</h2><span>{new Date(plan.recorded).toLocaleString()}</span></div>
    <p>APT uses cached metadata. Flatpak checks use recent inventory and configured remotes. Queueing rechecks the selected offer.</p>
    {plan.results.map(item => <div key={item.package}>
      <div className="queue-row">
        <strong>{item.package}</strong>
        {item.state === 'review_required' ?
          <button onClick={() => setSelected(item.package)}>Review {item.package}</button> :
          <span>{item.state === 'no_cached_offer' ? 'No cached upgrade' : item.state === 'no_inventory_offer' ? 'No offer in recent inventory' : 'Could not verify upgrade'}</span>}
      </div>
      {selected === item.package && item.preview && <UpdateReview
        preview={{...item.preview, sequence:plan.sequence, scope:item.package}} api={api} close={() => setSelected(null)}/>}
    </div>)}
  </section>;
}
