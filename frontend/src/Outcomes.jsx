import React, {useState} from 'react';

const steps = {
  waited: 'Waited without making changes',
  checked_connection: 'Checked the device connection',
  reconnected_idle: 'Reconnected an idle client',
  refreshed_discovery: 'Refreshed device discovery'
};
const guidance = {
  waited: 'Consider waiting briefly and checking the status again.',
  checked_connection: 'Check that the device is connected and awake.',
  reconnected_idle: 'If the client is idle and your work is saved, consider reconnecting it.',
  refreshed_discovery: 'Consider refreshing the device list in the application.'
};

export default function Outcomes({report, api}) {
  const [history, setHistory] = useState(report.outcomes);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  if (!history) return null;
  async function save(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const body = {report_id:report.id, ...Object.fromEntries(new FormData(form))};
    setBusy(true);
    setError('');
    try {
      setHistory(await api('incident-outcome', {method:'POST', body:JSON.stringify(body)}));
      form.reset();
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }
  const current = history.current;
  return <section aria-label="Incident outcomes">
    {!!history.prior.length && <>
      <h3>Earlier matching incidents</h3>
      <p>These results came from your local records. They don’t establish what caused recovery.</p>
      {history.prior.map(row => <div key={row.step} className="notice">
        <strong>{steps[row.step]}</strong>
        <p>The operation worked afterward in {row.worked} of {row.total} earlier incidents.</p>
        {row.worked > row.total / 2 && <p>{guidance[row.step]}</p>}
      </div>)}
    </>}
    <h3>Did the original operation work again?</h3>
    <p>Record what you already tried. Saving an outcome runs no commands and grants no approval.</p>
    {current && <p role="status">{steps[current.step]} · {current.result === 'worked' ? 'Worked afterward' : 'Still failed'} · {new Date(current.recorded).toLocaleString()}</p>}
    <form className="record-controls" onSubmit={save}>
      <select name="step" aria-label="Step tried" required defaultValue="">
        <option value="" disabled>Choose a step</option>
        {history.steps.map(step => <option key={step} value={step}>{steps[step]}</option>)}
      </select>
      <select name="result" aria-label="Original operation outcome" required defaultValue="">
        <option value="" disabled>Choose a result</option>
        <option value="worked">Worked afterward</option>
        <option value="failed">Still failed</option>
      </select>
      <button disabled={busy}>{current ? 'Correct outcome' : 'Save outcome'}</button>
    </form>
    {error && <p role="alert">{error}</p>}
  </section>;
}
