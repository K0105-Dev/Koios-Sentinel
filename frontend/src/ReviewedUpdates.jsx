import React, {useEffect, useState} from 'react';
import {Records} from './Evidence.jsx';

export default function ReviewedUpdates({api, refresh, audit, paused}) {
  const [page, setPage] = useState(1);
  const [list, setList] = useState(null);
  const [busy, setBusy] = useState(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  useEffect(() => {
    let current = true;
    api('reviewed-updates?page='+page).then(data => {
      if (current) { setList(data); setPage(data.page); }
    }).catch(e => { if (current) setError(e.message); });
    return () => { current = false; };
  }, [audit, page]);

  async function verify(item) {
    setBusy(item.id);
    setError('');
    setResult(null);
    try {
      const body = {request_id:item.id, fingerprint:item.fingerprint};
      setResult(await api('update-verify', {method:'POST', body:JSON.stringify(body)}));
      await refresh();
    } catch (e) { setError(e.message); }
    finally { setBusy(null); }
  }

  if (!list?.total && !error) return null;
  return <section className="panel" aria-label="Reviewed updates">
    <div className="panel-heading"><h2>Reviewed updates</h2><span>{list?.total} plans</span></div>
    <p>Check installed packages or ClamAV definitions against a review. This check cannot install or roll back software.</p>
    {paused && <p>Version checks are paused by the owner controls.</p>}
    {error && <p role="alert">{error}</p>}
    {list?.items.map(item => <article className="request-item" key={item.id}>
      <strong>{item.target}{item.operation !== 'refresh_definitions' && <> · {item.count} {item.count === 1 ? 'package' : 'packages'}</>}</strong>
      <p>Reviewed {new Date(item.reviewed).toLocaleString()} · {item.last_check ?
        'Last checked '+new Date(item.last_check).toLocaleString() : 'Not checked yet'}</p>
      <details><summary>Review fingerprint</summary><code>{item.fingerprint}</code></details>
      <button disabled={paused || !!busy} onClick={() => verify(item)}>
        {busy === item.id ? 'Checking…' : item.operation === 'refresh_definitions' ? 'Check definitions' : 'Verify installed versions'}
      </button>
      {result?.request_id === item.id && result.fingerprint === item.fingerprint && <div className="notice">
        {result.kind === 'definitions' ? <>
          <p role="status">Database serial {result.state} · {result.stale == null ? 'Age unknown' :
            result.age_hours + 'h old · ' + (result.stale ? 'Older than 48 hours' : 'Within 48 hours')}</p>
          <p>At review · {result.reviewed}</p>
          <p>Installed · {result.observed}</p>
        </> : <>
        <p role="status">{result.matched} of {result.total} packages match the reviewed versions.</p>
        <p>{result.restart === 'requested' ? 'System restart requested.' : 'Restart requirements unknown.'}</p>
        <Records title="Installed versions" columns={['Package','Architecture','Reviewed','Installed','Result']}
          rows={result.checks.map(c => [c.package,c.architecture,c.expected,c.observed,c.state.replaceAll('_',' ')])}/>
        </>}
        <p>{result.limitation}</p>
      </div>}
    </article>)}
    {list?.pages > 1 && <div className="record-controls">
      <button disabled={!!busy || page <= 1} onClick={() => setPage(page-1)}>Previous plans</button>
      <span>Page {page} of {list.pages}</span>
      <button disabled={!!busy || page >= list.pages} onClick={() => setPage(page+1)}>Next plans</button>
    </div>}
  </section>;
}
