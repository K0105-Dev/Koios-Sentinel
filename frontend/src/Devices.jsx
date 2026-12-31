import React, {useEffect, useState} from 'react';

const date = stamp => new Date(stamp).toLocaleString();

export default function Devices({api, refreshed}) {
  const [items, setItems] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    if (busy) return;
    let current = true;
    api('devices').then(rows => {if (current) setItems(rows);})
      .catch(e => {if (current) setError(e.message);});
    return () => {current = false;};
  }, [busy, refreshed]);

  async function exchange(operation, value) {
    setBusy(true);
    setError('');
    try {
      const importing = operation === 'import';
      if (importing && value.size > 1024) throw new Error('Choose a status file up to 1 KB.');
      const body = importing ? await value.text() : JSON.stringify({alias:value});
      if (!body) throw new Error('The selected file is empty.');
      const result = await api('devices/'+operation, {method:'POST', body});
      if (operation === 'export') {
        const link = document.createElement('a');
        link.href = URL.createObjectURL(new Blob([JSON.stringify(result)], {type:'application/json'}));
        link.download = 'koios-status-'+result.alias+'.json';
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 10000);
      } else setItems(result);
    } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }
  return <section className="panel" aria-label="Device snapshots">
    <h2>Share this device’s status</h2>
    <p>Choose an alias you’re comfortable sharing. The file includes pause settings, outstanding review count, last scan status and timestamps.</p>
    <form className="record-controls" onSubmit={e => {
      e.preventDefault();
      exchange('export', e.currentTarget.elements.alias.value);
    }}>
      <input name="alias" aria-label="Export alias" placeholder="e.g. Laptop-1" required maxLength={32}/>
      <button disabled={busy}>Download status</button>
    </form>
    <h2>Imported check-ins</h2>
    <p>Only import files from devices you trust. These snapshots are unverified and update manually. Approvals stay on each device.</p>
    <label className="record-controls">Import status file
      <input type="file" accept=".json" disabled={busy} onChange={e => {
        const file = e.target.files[0];
        e.target.value = '';
        if (file) exchange('import', file);
      }}/>
    </label>
    {error && <p role="alert" className="error">{error}</p>}
    {items?.length === 0 && <p>No check-ins yet. Download a status file on another device and import it here.</p>}
    {!!items?.length && <div className="table-wrap"><table aria-label="Device check-ins">
      <thead><tr><th>Alias</th><th>Observation</th><th>Last scan</th><th>Outstanding reviews</th><th>Last check-in</th><th>Local copy</th></tr></thead>
      <tbody>{items.map(row => <tr key={row.alias}>
        <td>{row.alias}</td>
        <td>{row.emergency_stop ? 'Stopped' : row.maintenance_mode ? 'Maintenance' : 'Unpaused'}
          {row.emergency_stop && row.maintenance_mode && <small>Maintenance active</small>}</td>
        <td>{row.scan_status ?? 'Unknown'}{row.last_scan && <small>{date(row.last_scan)}</small>}</td>
        <td>{row.outstanding}</td>
        <td>{date(row.checked_at)}{Date.now()-Date.parse(row.checked_at)>86400000 && <small className="danger-text">Over 24 hours old</small>}</td>
        <td><button disabled={busy} onClick={() => {
          if (window.confirm('Forget the local check-in for '+row.alias+'?')) exchange('forget',row.alias);
        }}>Forget</button></td>
      </tr>)}</tbody>
    </table></div>}
  </section>;
}
