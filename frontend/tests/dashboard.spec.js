import {test, expect} from '@playwright/test';

test('offline reports, queue, audit and untrusted evidence render safely', async ({page}) => {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  const external = [];
  page.on('request', request => {
    if (!request.url().startsWith('http://127.0.0.1:18765/')) external.push(request.url());
  });
  await page.goto('/#token=fixture-session');
  await expect(page.getByRole('heading', {name: 'Know what was checked.'})).toBeVisible();
  await expect(page.getByText('Maintenance mode is active.')).toBeVisible();
  await expect(page.getByRole('row').filter({hasText:'Antivirus'}).getByRole('cell', {name: 'incomplete'})).toBeVisible();
  await page.getByRole('row').filter({hasText:'Antivirus'}).getByRole('button', {name: 'Details'}).click();
  await expect(page.getByRole('heading', {name: 'Coverage gaps (1)'})).toBeVisible();
  await expect(page.getByText('<img src=x onerror=alert(1)>', {exact: false}).first()).toBeVisible();
  await expect(page.locator('img')).toHaveCount(0);
  await page.getByRole('button', {name: 'Review queue'}).click();
  await expect(page.getByText('Coverage is incomplete.')).toBeVisible();
  await expect(page.getByText('Inspect the local report', {exact:true})).toBeVisible();
  await expect(page.getByText('Advisory only. This review cannot authorize or execute an action.')).toBeVisible();
  await page.getByRole('button', {name: 'Activity log'}).click();
  await expect(page.getByText('maintenance mode', {exact: true})).toBeVisible();
  expect(external).toEqual([]);
  expect(errors).toEqual([]);
  await page.reload();
  await expect(page.getByRole('row').filter({hasText:'Antivirus'}).getByRole('cell', {name: 'incomplete'})).toBeVisible();
});

test('mobile layout and missing authentication', async ({page}) => {
  await page.setViewportSize({width:390, height:844});
  await page.goto('/');
  await expect(page.getByRole('alert')).toContainText('session link');
  await page.goto('/#token=fixture-session');
  await page.reload();
  await expect(page.getByRole('heading', {name:'Report history', exact:true})).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.screenshot({path:'test-results/dashboard-mobile.png', fullPage:true});
});


test('file-integrity reports show coverage and local change evidence', async ({page}) => {
  await page.goto('/#token=fixture-session');
  const watchers = page.getByRole('region', {name:'Integrity watchers'});
  await expect(watchers).toContainText('Periodic checks continue.');
  await expect(watchers).not.toContainText('private-integrity.txt');
  const alerts = page.getByRole('region', {name:'Active alerts'});
  await expect(alerts).toContainText('File integrity needs review');
  await expect(alerts).not.toContainText('private-integrity.txt');
  const row = page.getByRole('row').filter({hasText:'File integrity'});
  await expect(row).toBeVisible();
  await expect(row).toContainText('Not applicable');
  await expect(row).toContainText('1 / 1');
  await row.getByRole('button', {name:'Details'}).click();
  await expect(page.getByText('Baseline attributes changed', {exact:false}).first()).toBeVisible();
  await expect(page.getByText('Coverage gaps (0)', {exact:true})).toBeVisible();
});


test('rootcheck evidence remains visible with trusted-environment guidance', async ({page}) => {
  await page.goto('/#token=fixture-session');
  const held = page.getByRole('region', {name:'Preserved evidence'});
  await expect(held).toBeVisible();
  await held.getByRole('button', {name:'Review evidence'}).click();
  await expect(page.getByText('Rootcheck indicators require investigation from a trusted environment; they do not prove compromise.', {exact:true})).toBeVisible();
  await expect(page.locator('img')).toHaveCount(0);
  await expect(page.getByText('Rootcheck indicator: <img src=x onerror=alert(1)>', {exact:false}).first()).toBeVisible();
});


test('alert snooze and dismiss persist without removing held evidence', async ({page}) => {
  await page.goto('/#token=fixture-session');
  const active = page.getByRole('region', {name:'Active alerts'});
  const rootcheck = active.locator('.queue-row').filter({hasText:'Rootcheck evidence'});
  await rootcheck.getByRole('button', {name:'Remind me later'}).click();
  await expect(rootcheck).toContainText('snoozed');
  await page.reload();
  await expect(rootcheck).toContainText('snoozed');
  await rootcheck.getByRole('button', {name:'Dismiss', exact:true}).click();
  await expect(rootcheck).toHaveCount(0);
  await expect(page.getByRole('region', {name:'Preserved evidence'})).toBeVisible();
});

test('popup report link opens authenticated details', async ({page}) => {
  await page.goto('/#token=fixture-session&report=fixture-scan');
  await expect(page.getByRole('heading', {name:'Report details'})).toBeVisible();
  await expect(page.getByRole('heading', {name:'Coverage gaps (1)'})).toBeVisible();
});

test('monthly comparisons show drift alongside missing evidence', async ({page}) => {
  await page.goto('/#token=fixture-session');
  const row = page.getByRole('row').filter({hasText:'Monthly review'});
  await expect(row).toContainText('incomplete');
  await row.getByRole('button', {name:'Details'}).click();
  await expect(page.getByRole('region', {name:'Configuration evidence'})).toBeVisible();
  await expect(page.getByText('Startup differs from the accepted baseline', {exact:false}).first()).toBeVisible();
  await expect(page.getByRole('heading', {name:'Coverage gaps (5)'})).toBeVisible();
  await expect(page.getByRole('region', {name:'Configuration evidence'}).getByText('partial', {exact:true})).toHaveCount(5);
});

test('pending weekly scans explain battery deferral', async ({page}) => {
  await page.goto('/#token=fixture-session');
  const jobs = page.getByRole('region', {name:'Scheduled scans'});
  await expect(jobs).toContainText('Weekly filesystem scan');
  await expect(jobs).toContainText('Weekly update planning');
  await expect(jobs).toContainText('No installation.');
  await expect(jobs).toContainText('battery');
  await expect(jobs).toContainText('deferred');
  await expect(jobs).toContainText('Deferred work remains due.');
});

test('inventory starts with review items and resets pagination after filtering', async ({page}) => {
  await page.goto('/#token=fixture-session');
  await page.getByRole('row').filter({hasText:'Software inventory'}).getByRole('button').click();
  const panel = page.getByRole('region', {name:'Software evidence'});
  await expect(panel.getByRole('region', {name:'ClamAV definitions'})).toContainText('Older than 48 hours');
  await expect(panel.getByRole('table', {name:'Debian packages needing review'})).toContainText('unpacked');
  await expect(panel).toContainText('1–25 of 28');
  await panel.getByRole('button', {name:'Next'}).click();
  await expect(panel).toContainText('26–28 of 28');
  await panel.getByLabel('Update status').selectOption('updater_unverified');
  await expect(panel.getByRole('table', {name:'Packages',exact:true})).toContainText('local-only');
  await panel.getByLabel('Update status').selectOption('');
  await panel.getByLabel('Search packages').fill('PACKAGE-27');
  await expect(panel.getByRole('table', {name:'Packages',exact:true})).toContainText('unclassified');
  await expect(panel.getByRole('table', {name:'Packages',exact:true}).getByRole('row')).toHaveCount(2);
});

test('mobile health view distinguishes unknown counters from zero', async ({page}) => {
  await page.setViewportSize({width:390, height:844});
  await page.goto('/#token=fixture-session');
  await page.getByRole('row').filter({hasText:'Device health'}).getByRole('button').click();
  const panel = page.getByRole('region', {name:'Health evidence'});
  await expect(panel).toContainText('+3 °C vs median of 5');
  await expect(panel).toContainText('No readings available.');
  const first = panel.getByRole('table',{name:'Applications'}).getByRole('row').nth(1);
  await expect(first).toContainText('sample-app');
  await expect(first).toContainText('Unavailable');
  await expect(first).toContainText('0 B');
  await panel.getByLabel('Sort applications by').selectOption('rss_bytes');
  await expect(first).toContainText('large-app');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test('first incident alert links later evidence from another app', async ({page}) => {
  await page.goto('/#token=fixture-session');
  const row = page.getByRole('row').filter({hasText:'Application incident'}).filter({hasText:'urgent'});
  await row.getByRole('button').click();
  const timeline = page.getByRole('region', {name:'Incident timeline'});
  await expect(timeline).toContainText('Fixture printer');
  await expect(timeline).toContainText('Fixture sharing');
  await timeline.getByRole('button', {name:'View evidence'}).click();
  await expect(page.getByText('Selected scope: Fixture sharing', {exact:true})).toBeVisible();
});

test('diagnose a missing device and inspect local evidence', async ({page}) => {
  await page.goto('/#token=fixture-session');
  await page.getByText('Missing a device or shared service?').click();
  await page.getByLabel('Affected service').selectOption({label:'File sharing'});
  await page.getByLabel('Device alias').fill('localhost');
  await page.getByRole('button',{name:'Diagnose now'}).click();
  const checks = page.getByRole('region',{name:'Local diagnostic checks'});
  await expect(checks).toContainText('DNS resolver configured');
  await expect(checks).toContainText('Avahi discovery service');
  await expect(page.getByRole('region',{name:'Incident timeline'})).toContainText('localhost');
  await expect(checks).toContainText('Matching addresses in /etc/hosts');
  await checks.getByRole('button',{name:'Retry diagnostics'}).click();
  await expect(page.getByRole('region',{name:'Incident timeline'})).toContainText('File sharing · Recheck');
  await expect(page.getByText(/This recheck cannot confirm/).first()).toBeVisible();
});

test('APT previews show dependencies and clear stale results', async ({page}) => {
  await page.goto('/#token=fixture-session');
  await page.getByRole('row').filter({hasText:'Software inventory'}).getByRole('button').click();
  await page.route('**/api/update-preview', route => {
    const {package:name} = route.request().postDataJSON();
    if (name !== 'package-0') return route.fulfill({status:400,json:{error:'Package versions changed.'}});
    return route.fulfill({json:{report_id:'inventory',fingerprint:'exact',action:{target:name,parameters:{urgency:'unknown',restart:'unknown',
      recovery:'Review dependencies',changes:[{package:'dependency',installed:null,candidate:'3'}]}}}});
  });
  await page.getByRole('button', {name:'Preview package-0',exact:true}).click();
  await expect(page.getByRole('table',{name:'Proposed changes'})).toContainText('New package');
  await page.route('**/api/update-request', route => {
    expect(route.request().postDataJSON()).toEqual({report_id:'inventory',package:'package-0',fingerprint:'exact'});
    return route.fulfill({json:{state:'pending',expires_at:'2027-01-01T00:05:00Z'}});
  });
  await page.getByRole('button',{name:'Queue for review'}).click();
  await expect(page.getByText('Queued for review until', {exact:false})).toBeVisible();
  await expect(page.getByRole('button',{name:'Queue for review'})).toHaveCount(0);
  await page.getByRole('button', {name:'Preview package-1',exact:true}).click();
  await expect(page.getByText('Package versions changed.')).toBeVisible();
  await expect(page.getByRole('region',{name:'Update preview'})).toHaveCount(0);
});

test('Defender distinguishes stale, threshold and unknown signatures', async ({page}) => {
  await page.route('**/api/reports', route => route.fulfill({json:[49,48,null].map((age,i) => ({
    event_type:'defender', id:String(i), started_at:'2026-01-01T00:00:00Z', status:'incomplete',
    severity:'warning', coverage:{checked:1,discovered:1}, skipped_count:1, finding_count:0,
    signature_age_hours:age, signature_stale:age > 48
  }))}));
  await page.goto('/#token=fixture-session');
  const rows = page.getByRole('row').filter({hasText:'Microsoft Defender'});
  await expect(rows.nth(0)).toContainText('49.0h old');
  await expect(rows.nth(0)).toContainText('Older than 48 hours');
  await expect(rows.nth(1)).toContainText('48.0h old');
  await expect(rows.nth(1)).not.toContainText('Older than 48 hours');
  await expect(rows.nth(2)).toContainText('Age unknown');
});

test('daily pilot shows partial coverage, missing days and matching report', async ({page}) => {
  await page.setViewportSize({width:390, height:844});
  await page.goto('/#token=fixture-session');
  await page.getByRole('button',{name:'Daily pilot'}).click();
  const pilot = page.getByRole('region',{name:'Daily pilot evidence'});
  await expect(pilot).toContainText('1 of 7 days with a usable scan');
  await expect(pilot.getByText(/No daily report/)).toHaveCount(6);
  await expect(pilot).toContainText('2 / 3 files checked');
  await expect(pilot).toContainText('Service CPU 2.50s · Peak memory unknown');
  await expect(pilot).not.toContainText('private-client');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await pilot.getByRole('button',{name:'Open scan'}).click();
  await expect(page.getByRole('region',{name:'Report details'})).toContainText('/fixture/downloads');
});

test('service incident renders numeric exit evidence', async ({page}) => {
  await page.route('**/api/reports/*', async route => {
    const response = await route.fetch();
    const report = await response.json();
    report.evidence = {service_result:'exit-code',main_exit_status:42};
    await route.fulfill({response,json:report});
  });
  await page.goto('/#token=fixture-session');
  await page.getByRole('row').filter({hasText:'Application incident'}).filter({hasText:'urgent'}).first().getByRole('button').click();
  const checks = page.getByRole('region',{name:'Local diagnostic checks'});
  await expect(checks).toContainText('exit code');
  await expect(checks).toContainText('42');
});

test('printing diagnosis explains the limits of local queue evidence', async ({page}) => {
  await page.goto('/#token=fixture-session');
  await page.getByText('Missing a device or shared service?').click();
  await page.getByLabel('Device alias').fill('ExampleQueue');
  await page.getByRole('button',{name:'Diagnose now'}).click();
  await expect(page.getByRole('region',{name:'Local diagnostic checks'})).toContainText('Local print queue');
  await expect(page.getByRole('region',{name:'Report details'})).toContainText('No job was submitted');
});

test('review filters keep total outstanding and open the selected report', async ({page}) => {
  await page.goto('/#token=fixture-session');
  await page.getByRole('button',{name:'Review queue'}).click();
  const filter = page.getByLabel('Review status');
  await filter.selectOption('failed');
  await expect(page.getByText('No reports match this status.')).toBeVisible();
  const count = await page.getByRole('button',{name:'Review queue'}).textContent();
  await filter.selectOption('reviewed');
  await expect(page.getByText('Coverage is incomplete.')).toBeVisible();
  await expect(page.getByRole('button',{name:'Review queue'})).toHaveText(count);
  await page.getByRole('button',{name:'View report',exact:true}).click();
  await expect(page.getByRole('region',{name:'Report details'})).toContainText('/fixture/downloads');
});

test('interrupted file move shows the paths and verified mode in local details', async ({page}) => {
  await page.route('**/api/reports/recovery-test', route => route.fulfill({json:{
    id:'recovery-test',event_type:'vault_recovery',severity:'urgent',status:'incomplete',
    scope:['quarantine'],findings:[],errors:[],skipped:[],source:'/fixture/private-file',
    destination:'/fixture/quarantine/digest',move:{phase:'review_required',source_mode:'0400'}
  }}));
  await page.goto('/#token=fixture-session&report=recovery-test');
  const evidence = page.getByRole('region',{name:'File move evidence'});
  await expect(evidence).toContainText('review required');
  await expect(evidence).toContainText('/fixture/private-file');
  await expect(evidence).toContainText('/fixture/quarantine/digest');
  await expect(evidence).toContainText('0400');
  await expect(evidence.getByRole('button')).toHaveCount(0);
});

test('scan gaps retain raw reasons and reset pagination on filtering', async ({page}) => {
  await page.route('**/api/reports/fixture-scan', async route => {
    const response = await route.fetch();
    const report = await response.json();
    report.skipped = Array.from({length:26}, (_, i) => ({
      path:'/files/archive-'+i, reason:'Heuristics.Limits.Exceeded.MaxFileSize'
    }));
    report.skipped.push({path:'/private/notes', reason:'[Errno 13] Permission denied'});
    await route.fulfill({json:report});
  });
  await page.goto('/#token=fixture-session&report=fixture-scan');
  const entries = page.getByRole('region', {name:'Skipped entries'});
  await expect(entries.locator('tbody tr')).toHaveCount(25);
  await entries.getByText('Next').click();
  await expect(entries).toContainText('/private/notes');
  await page.getByLabel('Gap reason').selectOption({label:'Access denied (1)'});
  await expect(entries).toContainText('[Errno 13] Permission denied');
  await page.getByLabel('Search skipped paths').fill('ARCHIVE-25');
  await expect(page.getByText('No skipped paths match these filters.')).toBeVisible();
  await page.getByLabel('Gap reason').selectOption({label:'Scanner limits (26)'});
  await expect(entries.locator('tbody tr')).toHaveCount(1);
  await expect(entries).toContainText('Heuristics.Limits.Exceeded.MaxFileSize');
});

test('definition review is read-only and drops outdated evidence', async ({page}) => {
  await page.goto('/#token=fixture-session');
  await page.getByRole('row').filter({hasText:'Software inventory'}).getByRole('button').click();
  let changed = false;
  await page.route('**/api/definition-preview', route => {
    expect(Object.keys(route.request().postDataJSON())).toEqual(['report_id']);
    if (changed) return route.fulfill({status:400,json:{error:'Definitions changed.'}});
    return route.fulfill({json:{freshclam:{state:'inactive',startup:'disabled',timer:{state:'active',startup:'enabled'}},
      holds:['Observation mode blocks changes'],action:{target:'ClamAV system definitions',
      parameters:{urgency:'older than 48 hours',candidate:'unknown until repository contact'}}}});
  });
  const panel = page.getByRole('region',{name:'ClamAV definitions'});
  const button = panel.getByRole('button',{name:'Review definition refresh'});
  await button.click();
  await expect(panel).toContainText('inactive · Startup disabled');
  await expect(panel).toContainText('timer · active · Startup enabled');
  await expect(panel).toContainText('Observation mode blocks changes');
  changed = true;
  await button.click();
  await expect(panel.getByRole('alert')).toContainText('Definitions changed.');
  await expect(panel).not.toContainText('Startup disabled');
});

test('Windows scan stop is immediate and resume requires confirmation', async ({page}) => {
  let stopped = false;
  const actions = [];
  await page.route('**/api/status', route => route.fulfill({json:{
    defender_controls:true, emergency_stop:stopped, diagnostics_available:false
  }}));
  await page.route('**/api/defender-control', route => {
    const {action} = route.request().postDataJSON();
    actions.push(action);
    stopped = action === 'stop';
    return route.fulfill({json:{emergency_stop:stopped}});
  });
  await page.goto('/#token=fixture-session');
  const panel = page.getByRole('region', {name:'Defender scan controls'});
  await panel.getByText('Emergency stop').click();
  await expect(panel.getByText('Resume scans')).toBeVisible();
  page.once('dialog', dialog => dialog.dismiss());
  await panel.getByText('Resume scans').click();
  expect(actions).toEqual(['stop']);
  page.once('dialog', dialog => dialog.accept());
  await panel.getByText('Resume scans').click();
  await expect(panel.getByText('Emergency stop')).toBeVisible();
  expect(actions).toEqual(['stop', 'resume']);
});

test('Linux stop cancels work independently of maintenance and rejects a stale resume', async ({page}) => {
  await page.goto('/#token=fixture-session');
  const controls = page.getByRole('region', {name:'Observation controls'});
  await controls.getByText('Emergency stop', {exact:true}).click();
  const clear = controls.getByText('Clear emergency stop');
  await expect(clear).toBeVisible();
  const response = await page.request.post('/api/observation-control', {
    headers:{Authorization:'Bearer fixture-session'}, data:{action:'stop'}
  });
  expect(response.ok()).toBeTruthy();
  page.once('dialog', dialog => dialog.accept());
  await clear.click();
  await expect(controls.getByRole('alert')).toContainText('Pause state changed');
  await page.reload();
  page.once('dialog', dialog => dialog.dismiss());
  await clear.click();
  await expect(clear).toBeVisible();
  page.once('dialog', dialog => dialog.accept());
  await clear.click();
  await expect(controls.getByText('Emergency stop', {exact:true})).toBeVisible();
  await expect(controls.getByText('End maintenance mode')).toBeVisible();
  page.once('dialog', dialog => dialog.accept());
  await controls.getByText('End maintenance mode').click();
  await controls.getByText('Start maintenance mode').click();
  await expect(controls.getByText('End maintenance mode')).toBeVisible();
});

test('offline device exchange exports minimal status and keeps remote controls unavailable', async ({page}) => {
  await page.goto('/#token=fixture-session');
  const open = () => page.getByRole('button',{name:'Devices',exact:true}).click();
  await open();
  await expect(page.getByRole('button',{name:'Emergency stop'})).toHaveCount(0);
  await page.getByLabel('Export alias').fill('Desk-1');
  const wait = page.waitForEvent('download');
  await page.getByText('Download status').click();
  const download = await wait;
  const file = await download.path();
  const fs = await import('node:fs/promises');
  const raw = await fs.readFile(file,'utf8');
  expect(raw).not.toContain('private-client');
  const data = JSON.parse(raw);
  expect(data.maintenance_mode).toBe(true);
  const input = page.getByLabel('Import status file');
  await input.setInputFiles({name:'invalid.json', mimeType:'application/json',buffer:Buffer.from(JSON.stringify({...data,action:'resume'}))});
  await expect(page.getByRole('alert')).toContainText('Choose a Koios status file');
  await input.setInputFiles(file);
  await expect(page.getByRole('table',{name:'Device check-ins'})).toContainText('Desk-1');
  await page.reload();
  await open();
  await expect(page.getByText('Desk-1')).toBeVisible();
  page.once('dialog',dialog=>dialog.accept());
  await page.getByRole('button',{name:'Forget'}).click();
  await expect(page.getByText(/No check-ins yet/)).toBeVisible();
});

test('local questions follow scan evidence without transmitting the conversation', async ({page}) => {
  const posts = [];
  page.on('request', req => {if (req.method() === 'POST') posts.push(req.url());});
  await page.goto('/#token=fixture-session');
  await page.getByRole('button',{name:'Ask Koios'}).click();
  const panel = page.getByRole('region',{name:'Local questions'});
  await panel.getByText('How did my last scan go?').click();
  await expect(panel).toContainText('Checked 2 of 3 files');
  const input = panel.getByLabel('Question');
  await input.fill('What was skipped?');
  await input.press('Enter');
  await expect(panel).toContainText('Access denied (1)');
  await expect(panel).not.toContainText('private-client');
  await panel.getByText(/Open report/).first().click();
  await expect(page.getByRole('region',{name:'Report details'})).toContainText('fixture/unreadable');
  await input.fill('Approve and install updates <img src=x>');
  await input.press('Enter');
  await expect(panel).toContainText('I can only answer questions');
  await expect(panel.locator('img')).toHaveCount(0);
  await panel.getByText('Clear chat').click();
  await expect(panel).not.toContainText('Checked 2 of 3 files');
  expect(posts).toEqual([]);
});

test('Ask Koios uses only existing preview endpoints and clears failed previews', async ({page}) => {
  const posts = [];
  page.on('request', req => {if (req.method() === 'POST') posts.push(new URL(req.url()).pathname);});
  await page.goto('/#token=fixture-session');
  await page.getByRole('button',{name:'Ask Koios'}).click();
  const panel = page.getByRole('region',{name:'Local questions'});
  const input = panel.getByLabel('Question');
  await input.fill('What updates are available?');
  await input.press('Enter');
  await expect(panel).toContainText('28 packages need review');
  await input.fill('Which ones?');
  await input.press('Enter');
  await expect(panel).toContainText('package-0 (1 → 2)');
  await page.route('**/api/update-preview', route => {
    const payload = route.request().postDataJSON();
    expect(Object.keys(payload).sort()).toEqual(['package','report_id']);
    expect(payload.package).toBe('package-0');
    return route.fulfill({json:{action:{target:payload.package,parameters:{changes:[
      {package:payload.package, installed:'1',candidate:'2',archive:{state:'matched',architecture:'amd64',sha256:'a'.repeat(64)}},
      {package:'dep',installed:'2',candidate:'3',archive:{state:'missing'}}
    ]}}}});
  });
  await input.fill('Preview update for package-0');
  await input.press('Enter');
  await expect(panel).toContainText('Simulated upgrade for package-0');
  const changes = panel.getByRole('table', {name:'Proposed changes'});
  await expect(changes).toContainText('Missing');
  await changes.getByText('Matched (amd64)').click();
  await expect(changes.getByText('a'.repeat(64))).toBeVisible();
  await page.route('**/api/definition-preview', route => route.fulfill({status:400,json:{error:'Definitions changed.'}}));
  await panel.getByText('Preview definition refresh').click();
  await expect(panel).toContainText('Definitions changed.');
  await expect(panel.getByRole('region',{name:'Update preview'})).toHaveCount(0);
  await input.fill('Preview package-0 && resume');
  await input.press('Enter');
  await expect(panel).toContainText('I can only answer questions');
  expect(posts).toEqual(['/api/update-preview','/api/definition-preview']);
});

test('incident outcomes are explicit and editable without a repair', async ({page}) => {
  await page.goto('/#token=fixture-session');
  await page.getByText('Missing a device or shared service?').click();
  await page.getByLabel('Affected service').selectOption({label:'File sharing'});
  await page.getByLabel('Device alias').fill('Test share');
  await page.getByRole('button',{name:'Diagnose now'}).click();
  const outcomes = page.getByRole('region',{name:'Incident outcomes'});
  const posts = [];
  page.on('request', req => {if (req.method()==='POST') posts.push(new URL(req.url()).pathname);});
  await outcomes.getByLabel('Step tried').selectOption('refreshed_discovery');
  await outcomes.getByLabel('Original operation outcome').selectOption('failed');
  await outcomes.getByText('Save outcome').click();
  await expect(outcomes.getByRole('status')).toContainText('Still failed');
  await outcomes.getByLabel('Step tried').selectOption('refreshed_discovery');
  await outcomes.getByLabel('Original operation outcome').selectOption('worked');
  await outcomes.getByText('Correct outcome').click();
  await expect(outcomes.getByRole('status')).toContainText('Worked afterward');
  expect(posts).toEqual(['/api/incident-outcome','/api/incident-outcome']);
});

test('matching history suggests a successful step and keeps failures visible', async ({page}) => {
  await page.route('**/api/reports/history-example', route => route.fulfill({json:{
    id:'history-example',event_type:'incident',status:'incomplete',scope:['File sharing'],
    discovery_refresh:{state:'resolved',attempts:2,updated:'2026-12-30T12:00:00Z'},
    findings:[],skipped:[],errors:[],evidence:{},outcomes:{current:null,steps:['waited','refreshed_discovery'],
    prior:[{step:'waited',worked:0,total:2},{step:'refreshed_discovery',worked:2,total:3}]}
  }}));
  await page.goto('/#token=fixture-session&report=history-example');
  const panel = page.getByRole('region',{name:'Incident outcomes'});
  await expect(page.getByRole('region',{name:'Discovery lookup'})).toContainText('resolved · Attempts 2');
  await expect(panel).toContainText('0 of 2 earlier incidents');
  await expect(panel).not.toContainText('Consider waiting');
  await expect(panel).toContainText('2 of 3 earlier incidents');
  await expect(panel).toContainText('Consider refreshing the device list');
});

test('open requests require explicit denial and use the displayed fingerprint', async ({page}) => {
  let decision;
  const item = {id:'request-1',fingerprint:'fixture-fingerprint',state:'pending',
    expires_at:'2026-12-31T12:30:00Z',level:'restricted',
    action:{operation:'quarantine',target:'<img src=x>',reason:'Investigate a detection'}};
  await page.route('**/api/requests?page=*',route=>route.fulfill({json:{
    page:1,pages:1,total:decision?0:1,items:decision?[]:[item]}}));
  await page.route('**/api/requests/decline',route=>{
    decision=route.request().postDataJSON();
    return route.fulfill({json:{state:'denied'}});
  });
  await page.goto('/#token=fixture-session');
  await page.getByRole('button',{name:'Activity log'}).click();
  const panel=page.getByRole('region',{name:'Open requests'});
  await expect(panel).toContainText('<img src=x>');
  await expect(panel.locator('img')).toHaveCount(0);
  await panel.getByText('Exact action and fingerprint').click();
  await expect(panel.getByText('fixture-fingerprint')).toBeVisible();
  page.once('dialog',dialog=>dialog.dismiss());
  await panel.getByText('Deny request').click();
  expect(decision).toBeUndefined();
  page.once('dialog',dialog=>dialog.accept());
  await panel.getByText('Deny request').click();
  await expect(panel).toContainText('No open requests.');
  expect(decision).toEqual({id:item.id,fingerprint:item.fingerprint,decision:'deny'});
});

test('pilot assessments persist locally and keep scan severity unchanged', async ({page}) => {
  await page.goto('/#token=fixture-session&report=fixture-scan');
  const label = page.getByLabel('Local assessment for finding 1');
  await label.selectOption('possible_false_alarm');
  await expect(label).toHaveValue('possible_false_alarm');
  await expect(label).toBeEnabled();
  await page.reload();
  await page.getByRole('button',{name:'Daily pilot'}).click();
  const totals = page.getByRole('region',{name:'Pilot assessments'});
  await expect(totals).toContainText('1 possible false alarm');
  await expect(totals).not.toContainText('private-client');
  await page.getByRole('button',{name:'Open scan'}).click();
  await expect(label).toHaveValue('possible_false_alarm');
  await label.selectOption('concern');
  await expect(totals).toContainText('1 security concern');
  await label.selectOption('unreviewed');
  await expect(totals).toContainText('1 unreviewed');
  await page.getByRole('button',{name:'Report history'}).click();
  await expect(page.getByRole('row').filter({hasText:'Antivirus'})).toContainText('urgent');
});

test('daily pilot distinguishes interrupted recovery from untested checks', async ({page}) => {
  await page.route('**/api/jobs', async route => {
    const response = await route.fetch();
    const jobs = await response.json();
    jobs.pilot.recovery = {state:'interrupted',started_at:'2026-12-31T10:00:00Z',
      checks:{file:{state:'passed',seconds:0.5},package:{state:'interrupted'},definitions:{state:'not_run'}}};
    await route.fulfill({json:jobs});
  });
  await page.goto('/#token=fixture-session');
  await page.getByRole('button',{name:'Daily pilot'}).click();
  const drills = page.getByRole('region',{name:'Recovery drills'});
  await expect(drills).toContainText('Latest run · interrupted');
  await expect(drills).toContainText('passed · 0.5s');
  await expect(drills).toContainText('not run');
  await expect(drills).toContainText('disposable copies');
});

test('manager restart evidence stays distinct from live pilot coverage', async ({page}) => {
  await page.route('**/api/jobs', async route => {
    const response = await route.fetch();
    const jobs = await response.json();
    jobs.pilot.catch_up_verification = {recorded_at:'2027-01-01T03:00:00Z', delay_seconds:0.65};
    await route.fulfill({json:jobs});
  });
  await page.goto('/#token=fixture-session');
  await page.getByRole('button',{name:'Daily pilot'}).click();
  const check = page.getByRole('region',{name:'Missed-run catch-up'});
  await expect(check).toContainText('One scan started 0.65s after restart');
  await expect(check).toContainText('no duplicate');
  await expect(check).toContainText('disposable timer');
  await expect(page.getByText('1 of 7 days with a usable scan')).toBeVisible();
});

test('firewall evidence separates reported application from blocked destinations', async ({page}) => {
  await page.route('**/api/reports/*', async route => {
    const response = await route.fetch();
    const report = await response.json();
    report.application = 'File sharing';
    report.evidence = {ufw_outbound:3,ufw_endpoints:[{peer:'2001:db8::1',protocol:'TCP',port:445,blocks:2}]};
    await route.fulfill({response,json:report});
  });
  await page.goto('/#token=fixture-session');
  await page.getByRole('row').filter({hasText:'Application incident'}).filter({hasText:'urgent'}).first().getByRole('button').click();
  const panel = page.getByRole('region',{name:'Blocked destinations'});
  await expect(panel).toContainText('2001:db8::1');
  await expect(panel).toContainText('TCP port 445 · 2 blocks');
  await expect(panel).toContainText('does not identify the sending application');
  await expect(panel).toContainText('Some blocks have no verified');
  await expect(panel.getByRole('button')).toHaveCount(0);
});

test('reviewed plans verify the selected fingerprint and show incomplete configuration', async ({page}) => {
  const item = {id:'plan', target:'editor', count:2, fingerprint:'exact', reviewed:'2026-12-31T12:00:00Z'};
  await page.route('**/api/status',async route=>{
    const response=await route.fetch();
    await route.fulfill({response,json:{...await response.json(),maintenance_mode:false,emergency_stop:false}});
  });
  await page.route('**/api/reviewed-updates?page=*',route=>route.fulfill({json:{
    total:1,items:[item],pages:1,page:1}}));
  await page.route('**/api/update-verify',route=>{
    expect(route.request().postDataJSON()).toEqual({request_id:'plan',fingerprint:'exact'});
    return route.fulfill({json:{request_id:'plan',fingerprint:'exact',matched:1,total:2,restart:'requested',
      checks:['matched','needs_attention'].map((state,i)=>({package:'app'+i,architecture:'amd64',expected:'2',observed:'2',state}))}});
  });
  await page.goto('/#token=fixture-session');
  await page.getByRole('button',{name:'Activity log'}).click();
  const panel=page.getByRole('region',{name:'Reviewed updates'});
  await panel.getByText('Verify installed versions').click();
  await expect(panel).toContainText('1 of 2 packages match');
  await expect(panel).toContainText('needs attention');
  await expect(panel).toContainText('System restart requested');
});

test('software review links to the inventory and filters changed offers', async ({page}) => {
  await page.route('**/api/reports/*', async route => {
    const response = await route.fetch();
    const report = await response.json();
    if (report.event_type === 'inventory') {
      report.offer_outcomes = {snap:{previous:'2026-12-30T10:00:00Z',
        rows:[{name:'snap-fixture',offered:'1',offered_revision:'41',installed:'1',
          installed_revision:'41',state:'matched'}]}};
      report.offer_outcomes.flatpak_user = {previous:'2026-12-30T10:00:00Z',
        rows:[{name:'flatpak-fixture',branch:'stable',architecture:'x86_64',origin:'remote',
          offered:'123456abcdef',installed:'123456abcdef',state:'matched'}]};
      report.packages.flatpak = [{name:'flatpak-fixture',installation:'user',origin:'remote',
        arch:'x86_64',branch:'stable',candidate_commit:'123456abcdef',state:'review_required'}];
      report.snap_offer_count = 1;
      report.packages.snap = [{name:'snap-fixture',revision:'41',version:'1',state:'review_required',
        candidate:'2',candidate_revision:'42',classification:'unclassified'}];
      report.snap_changes = [{id:'369',kind:'Automatic refresh',status:'Error',
        started:'2026-12-31T15:28:52-08:00',ready:'2026-12-31T15:29:01-08:00'}];
      report.offer_comparison = {changed:1};
      report.packages.apt[3].changed_offer = true;
    }
    await route.fulfill({response,json:report});
  });
  await page.goto('/#token=fixture-session');
  const panel=page.getByRole('region',{name:'Software review'});
  await expect(panel).toContainText('28 cached APT offers');
  await expect(panel).toContainText('older than 48 hours');
  await panel.getByRole('button',{name:'Review software'}).click();
  const outcomes = page.getByRole('region',{name:'Previous offers'});
  await expect(outcomes).toContainText('1 of 1 matched');
  await expect(outcomes.getByRole('table',{name:'Snap version checks'})).toContainText('1 (rev 41)');
  const commits = outcomes.getByRole('table',{name:'Flatpak user commits'});
  await expect(commits).toContainText('stable · remote');
  await expect(commits).toContainText('prefix match');
  await expect(outcomes).toContainText('0 of 1 matched');
  const snapHistory = page.getByRole('table',{name:'Snap changes'});
  await expect(snapHistory).toContainText('Automatic refresh');
  await expect(snapHistory).toContainText('Error');
  await page.getByLabel('Update status').selectOption('changed');
  const table=page.getByRole('table',{name:'Packages',exact:true});
  await expect(table.getByRole('row')).toHaveCount(2);
  await expect(table).toContainText('package-3');
  await page.getByLabel('Update status').selectOption('review_required');
  await page.getByLabel('Search packages').fill('snap-fixture');
  await expect(table).toContainText('2 (rev 42)');
  await expect(table.getByRole('button')).toHaveCount(0);
  await page.getByLabel('Search packages').fill('flatpak-fixture');
  await expect(table).toContainText('flatpak · user · remote');
  await expect(table).toContainText('123456abcdef');
  await expect(table.getByRole('button')).toHaveCount(0);
});

test('weekly package plan queues only the selected simulation', async ({page}) => {
  const weekly_plan = {sequence:'7',recorded:'2027-01-01T01:00:00Z',results:[
    {package:'editor',state:'review_required',preview:{fingerprint:'exact',action:{target:'editor',
      parameters:{changes:[{package:'editor',installed:'1',candidate:'2'}]}}}},
    {package:'viewer',state:'unverified'},{package:'reader',state:'no_cached_offer'}]};
  await page.route('**/api/jobs', route=>route.fulfill({json:{jobs:[],weekly_plan}}));
  await page.route('**/api/weekly-request',route=>{
    expect(route.request().postDataJSON()).toEqual({sequence:'7',package:'editor',fingerprint:'exact'});
    return route.fulfill({json:{state:'pending',expires_at:'2027-01-01T02:00:00Z'}});
  });
  await page.goto('/#token=fixture-session');
  await page.getByRole('button',{name:'Activity log'}).click();
  const plan = page.getByRole('region',{name:'Weekly update plan'});
  await expect(plan).toContainText('No cached upgrade');
  await expect(plan).toContainText('Could not verify upgrade');
  await plan.getByRole('button',{name:'Review editor'}).click();
  await plan.getByRole('button',{name:'Queue for review'}).click();
  await expect(plan).toContainText('Queued for review');
});

test('running daily service does not count as a usable report', async ({page}) => {
  await page.route('**/api/jobs',async route=>{
    const response=await route.fetch();
    const jobs=await response.json();
    const day=jobs.pilot.without_usable_scan[0];
    jobs.pilot.service={state:'running',timer:'active',started:day+'T23:55:00-08:00',
      cpu_nsec:3200000000,memory_bytes:1048576};
    await route.fulfill({response,json:jobs});
  });
  await page.goto('/#token=fixture-session');
  await page.getByRole('button',{name:'Daily pilot'}).click();
  const panel=page.getByRole('region',{name:'Daily pilot evidence'});
  await expect(panel).toContainText('1 of 7 days with a usable scan');
  await expect(panel).toContainText('Scan in progress');
  await expect(panel.getByRole('region',{name:'Daily service'})).toContainText('CPU time 3.2s');
  await expect(panel.getByText(/No daily report/)).toHaveCount(5);
});

test('daily pilot explains coverage gaps by cause', async ({page}) => {
  await page.route('**/api/jobs', async route => {
    const jobs = await (await route.fetch()).json();
    const attempt = Object.values(jobs.pilot.days).flat(2)[0];
    attempt.gaps = 4;
    attempt.gap_counts = {'File size limit':3, 'Access denied':1};
    await route.fulfill({json:jobs});
  });
  await page.goto('/#token=fixture-session');
  await page.getByRole('button',{name:'Daily pilot'}).click();
  await expect(page.getByRole('region',{name:'Daily pilot evidence'}))
    .toContainText('File size limit 3 · Access denied 1');
});

test('reviewed definitions distinguish serial advancement from freshness', async ({page}) => {
  const item = {id:'defs', operation:'refresh_definitions', target:'ClamAV system definitions',
    fingerprint:'reviewed', reviewed:'2026-12-31T12:00:00Z'};
  await page.route('**/api/status', async route => {
    const response = await route.fetch();
    await route.fulfill({response,json:{...await response.json(),maintenance_mode:false,emergency_stop:false}});
  });
  await page.route('**/api/reviewed-updates?page=*',route=>route.fulfill({json:{
    total:1,items:[item],pages:1,page:1}}));
  await page.route('**/api/update-verify',route=>{
    expect(route.request().postDataJSON()).toEqual({request_id:item.id,fingerprint:item.fingerprint});
    return route.fulfill({json:{request_id:item.id,fingerprint:item.fingerprint,kind:'definitions',
      state:'advanced',stale:true,age_hours:60,reviewed:'ClamAV 1/123/old',observed:'ClamAV 1/124/new'}});
  });
  await page.goto('/#token=fixture-session');
  await page.getByRole('button',{name:'Activity log'}).click();
  const panel = page.getByRole('region',{name:'Reviewed updates'});
  await panel.getByText('Check definitions').click();
  await expect(panel).toContainText('Database serial advanced · 60h old · Older than 48 hours');
  await expect(panel).toContainText('Installed · ClamAV 1/124/new');
  await expect(page.getByRole('button',{name:'Refresh',exact:true})).toBeEnabled();
});

test('desktop scan controls submit only explicit scan and schedule choices', async ({page}) => {
  let frequency = 'daily';
  const actions = [];
  await page.route('**/api/status', async route => {
    const response = await route.fetch();
    const status = await response.json();
    status.maintenance_mode = false; status.emergency_stop = false;
    status.scan_control = {frequency, options:['daily','twice_daily','weekly'], platform:'linux'};
    await route.fulfill({response,json:status});
  });
  await page.route('**/api/scan-control', async route => {
    const {action} = route.request().postDataJSON();
    actions.push(action);
    if (action !== 'start') frequency = action;
    await route.fulfill({json:{frequency}});
  });
  await page.goto('/#token=fixture-session');
  const panel = page.getByRole('region',{name:'Scan controls'});
  await panel.getByRole('button',{name:'Scan now'}).click();
  await expect(panel).toContainText('Scan requested');
  await panel.getByLabel('Scan frequency').selectOption('weekly');
  expect(actions).toEqual(['start']);
  await panel.getByRole('button',{name:'Save schedule'}).click();
  await expect(panel).toContainText('Schedule saved');
  await expect(panel.getByLabel('Scan frequency')).toHaveValue('weekly');
  expect(actions).toEqual(['start','weekly']);
});

test('Flatpak queues the displayed installation and fingerprint only', async ({page}) => {
  const ref = 'app/org.example.Reader/x86_64/stable';
  const scope = {report_id:'inventory', installation:'user', ref};
  await page.route('**/api/status', async route => {
    const response = await route.fetch();
    await route.fulfill({response,json:{...await response.json(),maintenance_mode:false,emergency_stop:false}});
  });
  await page.route('**/api/reports/*', async route => {
    const response = await route.fetch();
    const report = await response.json();
    scope.report_id = report.id;
    report.packages.flatpak = [{name:'org.example.Reader', flatpak_ref:ref, installation:'user',
      state:'review_required', origin:'fixture', branch:'stable', arch:'x86_64'}];
    await route.fulfill({response,json:report});
  });
  await page.route('**/api/flatpak-preview', route => {
    expect(route.request().postDataJSON()).toEqual(scope);
    return route.fulfill({json:{report_id:scope.report_id,fingerprint:'displayed',action:{target:ref,
      parameters:{adapter:'flatpak_review',installation:'user',origin:'fixture',
        changes:[{installed:'a'.repeat(64),candidate:'b'.repeat(64)}]}}}});
  });
  await page.route('**/api/flatpak-request', route => {
    expect(route.request().postDataJSON()).toEqual({...scope,fingerprint:'displayed'});
    return route.fulfill({json:{expires_at:'2027-01-02T00:00:00Z'}});
  });
  await page.goto('/#token=fixture-session');
  await page.getByRole('row').filter({hasText:'Software inventory'}).getByRole('button').click();
  await page.getByLabel('Search packages').fill('Reader');
  await page.getByRole('button',{name:'Preview Flatpak org.example.Reader'}).click();
  const panel = page.getByRole('region',{name:'Flatpak preview'});
  await expect(panel).toContainText('b'.repeat(64));
  await panel.getByRole('button',{name:'Queue for review'}).click();
  await expect(panel).toContainText('Queued for review');
});

test('weekly Flatpak review retains the schedule sequence and exact scope', async ({page}) => {
  const target = 'runtime/org.example.Base/x86_64/stable';
  const scope = 'flatpak:user:' + target;
  const preview = {fingerprint:'exact',action:{target,parameters:{adapter:'flatpak_review',
    installation:'user', origin:'fixture', changes:[{installed:'old',candidate:'new'}]}}};
  const weekly_plan = {sequence:'42',recorded:'2027-01-01T01:00:00Z',
    results:[{package:scope,state:'review_required',preview}]};
  await page.route('**/api/jobs', route=>route.fulfill({json:{jobs:[],weekly_plan}}));
  await page.route('**/api/weekly-request',route=>{
    expect(route.request().postDataJSON()).toEqual({sequence:'42',package:scope,fingerprint:'exact'});
    return route.fulfill({json:{state:'pending',expires_at:'2027-01-01T02:00:00Z'}});
  });
  await page.goto('/#token=fixture-session');
  await page.getByRole('button',{name:'Activity log'}).click();
  const plan = page.getByRole('region',{name:'Weekly update plan'});
  await plan.getByRole('button',{name:'Review ' + scope}).click();
  await expect(plan).toContainText('user installation · fixture');
  await plan.getByRole('button',{name:'Queue for review'}).click();
  await expect(plan).toContainText('Queued for review');
});

test('externally paused timer keeps manual scans available without showing a daily schedule', async ({page}) => {
  await page.route('**/api/status', async route => {
    const response = await route.fetch();
    const status = await response.json();
    status.maintenance_mode = false; status.emergency_stop = false;
    status.scan_control = {frequency:null, timer_state:'inactive', options:[], platform:'linux'};
    await route.fulfill({response,json:status});
  });
  await page.goto('/#token=fixture-session');
  const panel = page.getByRole('region',{name:'Scan controls'});
  await expect(panel).toContainText('Scan timer is inactive');
  await expect(panel.getByRole('button',{name:'Scan now'})).toBeEnabled();
  await expect(panel.getByLabel('Scan frequency')).toHaveCount(0);
  await expect(panel.getByRole('button',{name:'Save schedule'})).toHaveCount(0);
});
