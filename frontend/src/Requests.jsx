import React, {useEffect, useState} from 'react';

export default function Requests({api, refresh, audit}) {
  const [page, setPage] = useState(1);
  const [list, setList] = useState(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  useEffect(() => {
    let current = true;
    api('requests?page='+page).then(result => {
      if (current) {
        setList(result);
        setPage(result.page);
        setError('');
      }
    }).catch(e => {
      if (current) { setError(e.message); setList(null); }
    });
    return () => {current = false;};
  }, [audit, page]);

  async function decline(item) {
    const revoke = item.state === 'approved';
    if (!window.confirm((revoke ? 'Revoke the unused approval for ' : 'Deny the request for ')+
        item.action.operation.replaceAll('_',' ')+' on '+item.action.target+'?')) return;
    setBusy(true);
    setMessage('');
    try {
      const body = {id:item.id, fingerprint:item.fingerprint, decision:revoke ? 'revoke' : 'deny'};
      const result = await api('requests/decline', {method:'POST',body:JSON.stringify(body)});
      setMessage('Request '+result.state+'.');
    } catch (e) { setMessage(e.message); }
    finally { await refresh(); setBusy(false); }
  }

  return <section className="panel" aria-label="Open requests">
    <div className="panel-heading"><h2>Open requests</h2><span>{list?.total ?? '—'} active</span></div>
    <p>Review proposals or withdraw unused file move approvals. Approval and execution require separate local steps.</p>
    {error && <p role="alert">{error}</p>}
    {message && <p role="status">{message}</p>}
    {list?.total === 0 && <p>No open requests.</p>}
    {list?.items.map(item => <article key={item.id} className="request-item">
      <strong>{item.action.operation.replaceAll('_',' ')} · {item.level} · {item.state}</strong>
      <p>Target <code>{item.action.target}</code></p>
      <p>{item.action.reason}</p>
      <small>Expires {new Date(item.expires_at).toLocaleString()} · Request {item.id}</small>
      <details><summary>Exact action and fingerprint</summary>
        <pre>{JSON.stringify(item.action,null,2)}</pre><code>{item.fingerprint}</code>
      </details>
      <button disabled={busy} onClick={() => decline(item)}>
        {item.state === 'approved' ? 'Revoke unused approval' : 'Deny request'}
      </button>
    </article>)}
    {list?.pages > 1 && <div className="record-controls">
      <button disabled={busy || page <= 1} onClick={() => setPage(page-1)}>Previous</button>
      <span>Page {list.page} of {list.pages}</span>
      <button disabled={busy || page >= list.pages} onClick={() => setPage(page+1)}>Next</button>
    </div>}
  </section>;
}
