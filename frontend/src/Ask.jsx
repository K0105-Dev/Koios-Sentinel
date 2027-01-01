import React, {useState} from 'react';
import {UpdateReview, DefinitionReview, gapCategory} from './Evidence.jsx';

const help = 'Ask about scan coverage, skipped files, alerts, pending reviews, maintenance, file changes or updates. I can only answer questions and show previews.';
const missing = 'I couldn’t find a matching report among the latest 100 local reports.';
const examples = ['How did my last scan go?', 'What needs review?', 'Why are scans paused?'];
const date = value => new Date(value).toLocaleString();

async function answer(question, data, previous, api) {
  const q = question.trim().toLowerCase().replace(/\?+$/, '').trim();
  const latest = (...types) => data.reports.find(r => types.includes(r.event_type));
  const scan = latest('scan','defender');
  const inventory = latest('inventory');
  const follow = /^(which ones|which packages|why|what was missed|what was skipped|show gaps|tell me more|what about coverage)$/.test(q);
  const preview = q.match(/^preview (?:the )?(?:update (?:for )?)?([a-z0-9][a-z0-9+.-]+(?::[a-z0-9-]+)?)$/);
  const definitions = /^preview (?:a |the )?(?:clamav )?definitions?(?: refresh| update)?$/.test(q);
  if (definitions || preview) {
    if (data.status.defender_controls) return {text:'Package and ClamAV previews are available on Linux only.'};
    if (data.status.emergency_stop) return {text:'Emergency stop is active. Previews are paused.'};
    if (!inventory) return {text:missing};
    const body = {report_id:inventory.id};
    if (!definitions) body.package = preview[1];
    const result = await api(definitions ? 'definition-preview' : 'update-preview',
      {method:'POST', body:JSON.stringify(body)});
    return {report:inventory, text:'This local preview made no changes.', preview:result};
  }
  if (/\b(approve|execute|run|install|remove|delete|disable|enable|resume|quarantine|restore|apply|repair)\b/.test(q)) {
    return {text:help};
  }
  if (/\b(paused|stopped|maintenance|emergency stop|operating mode)\b/.test(q)) {
    const reasons = [];
    if (data.status.emergency_stop) reasons.push('Emergency stop is active.');
    if (data.status.maintenance_mode) reasons.push('Maintenance mode is active.');
    return {text:reasons.length ? reasons.join(' ')+' New scans are paused.' :
      'Neither emergency stop nor maintenance mode is active. Scheduled jobs may still be waiting for resources.'};
  }
  if (/\b(reviews?|queue|pending|alerts?|urgent)\b/.test(q)) {
    return {text:data.reviews.outstanding+' outstanding reviews and '+data.alerts.length+
      ' active alerts in the dashboard. The review queue includes reports without findings.'};
  }
  if (/\b(updates?|packages?|upgrades?)\b/.test(q) || (follow && previous?.event_type === 'inventory')) {
    const report = follow ? previous : inventory;
    if (!report) return {text:missing};
    if (follow) {
      const full = await api('reports/'+encodeURIComponent(report.id));
      const offers = (full.packages.apt ?? []).filter(row => row.state === 'review_required');
      return {report, text:offers.length ? 'APT offers from this inventory. '+
        offers.slice(0,8).map(row => row.name+' ('+row.version+' → '+row.candidate+')').join(', ')+
        (offers.length > 8 ? '. Open the report for all '+offers.length+' offers.' : '.') :
        'No APT offers recorded. Check inventory coverage before concluding the system is current.'};
    }
    const counts = report.package_counts;
    return {report, text:'Inventory '+report.status+'. '+counts.review_required+' packages need review. Update status is unknown for '+
      counts.update_unknown+'. Open the inventory for names, then ask “Preview update for PACKAGE”.'};
  }
  if (/\b(integrity|modified|changed|file changes)\b/.test(q)) {
    const report = latest('integrity');
    if (!report) return {text:missing};
    const c = report.change_counts;
    return {report, text:'File integrity check '+report.status+'. '+c.added+' added, '+c.modified+
      ' modified, '+c.deleted+' deleted and '+c.missing+' missing.'};
  }
  if (/\b(scan|scans|skipped|coverage|gaps|antivirus|definitions|signatures|findings|malware)\b/.test(q) || follow) {
    const report = follow && previous ? previous : scan;
    if (!report) return {text:missing};
    const c = report.coverage;
    const age = report.signature_age_hours;
    if (report.event_type === 'scan' && report.skipped_count && (follow || /skipped|gaps/.test(q))) {
      const full = await api('reports/'+encodeURIComponent(report.id));
      const counts = new Map();
      for (const entry of full.skipped) {
        const group = gapCategory(entry.reason);
        counts.set(group, (counts.get(group) ?? 0) + 1);
      }
      return {report, text:'Coverage gaps by reason. '+Array.from(counts, ([key,n]) => key+' ('+n+')').join(', ')+
        '. Gaps can include directories excluded before file counting. Open the report for individual paths.'};
    }
    let text = 'Status '+report.status+'. Checked '+c.checked+' of '+c.discovered+' '+c.unit+
      '. Recorded '+report.finding_count+' findings, '+report.skipped_count+' coverage gaps and '+report.error_count+' errors.';
    if (report.event_type === 'defender') text += ' Defender reports command outcomes only. File coverage is unknown.';
    if (['defender','scan'].includes(report.event_type)) {
      text += age == null ? ' Definition age was unknown.' : ' Definitions were '+age.toFixed(1)+' hours old at scan time.';
      if (report.skipped_count) text += ' Open the report to inspect skipped entries.';
      text += ' These results cannot establish that the device is safe.';
    }
    return {report, text};
  }
  return {text:help};
}

export default function Ask({data, api, inspect, clearReport}) {
  const [history, setHistory] = useState([]);
  const [question, setQuestion] = useState('');
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState(null);
  async function ask(value) {
    const prompt = value.trim();
    if (busy || !prompt) return;
    setBusy(true);
    setQuestion('');
    setPreview(null);
    clearReport();
    let result;
    try { result = await answer(prompt, data, history[0]?.report, api); }
    catch (error) { result = {text:error.message}; }
    setPreview(result.preview ?? null);
    setHistory(rows => [{prompt, text:result.text, report:result.report, time:new Date()}, ...rows.slice(0,11)]);
    setBusy(false);
  }
  return <section className="panel ask" aria-label="Local questions">
    <div className="panel-heading"><h2>Ask about this device</h2>
      <button disabled={!history.length || busy} onClick={() => {
        setHistory([]); setPreview(null); setQuestion(''); clearReport();
      }}>Clear chat</button>
    </div>
    <p>Rule-based answers use the latest 100 reports and dashboard counts. Questions stay in this tab.
      Linux previews use the local policy checks and appear in the activity log.</p>
    <form className="record-controls" onSubmit={e => {e.preventDefault(); ask(question);}}>
      <input aria-label="Question" placeholder="Ask a question…" autoComplete="off" maxLength={240}
        value={question} onChange={e => setQuestion(e.target.value)}/>
      <button disabled={busy || !question.trim()}>Ask</button>
    </form>
    <div className="record-controls">{[...examples, ...(!data.status.defender_controls ? ['Preview definition refresh'] : [])]
      .map(item => <button key={item} disabled={busy} onClick={() => ask(item)}>{item}</button>)}</div>
    {busy && <p role="status">Checking local evidence…</p>}
    <div aria-live="polite">{history.map(({prompt,text,report,time},index) =>
      <article key={time.getTime()}><strong>{prompt}</strong><p>{text}</p>
        {report && <button onClick={() => inspect(report.id)}>Open report · {date(report.started_at)}</button>}
        {index === 0 && preview && (preview.freshclam ?
          <DefinitionReview preview={preview} api={api} close={() => setPreview(null)}/> :
          <UpdateReview preview={preview} api={api} close={() => setPreview(null)}/>)}
        <small>Answered {date(time)}</small>
      </article>)}</div>
  </section>;
}
