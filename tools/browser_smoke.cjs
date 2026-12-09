// Runs a real browser while routing requests in-process to disposable Flask handlers.
const { chromium } = require(process.env.CLOUDDR_PLAYWRIGHT_MODULE || 'playwright');
const { spawn } = require('node:child_process');
const { createInterface } = require('node:readline');
const { randomBytes } = require('node:crypto');
const { mkdir } = require('node:fs/promises');
const assert = require('node:assert/strict');
const { join } = require('node:path');
const source = join(__dirname, '..');
const origin = 'http://clouddr-smoke.invalid';
const testPassword = randomBytes(32).toString('base64url');
const child = spawn(process.env.CLOUDDR_PYTHON || join(source, '.venv/bin/python'), [join(__dirname, 'browser_bridge.py'), source],
  { stdio: ['pipe', 'pipe', 'inherit'], env: { PATH: process.env.PATH, CLOUDDR_UI_TEST_PASSWORD: testPassword,
    CLOUDDR_PRACTICE_UI: process.env.CLOUDDR_PRACTICE_UI ?? '0' } });
const pending = new Map();
const errors = [];
const operations = [];
let sequence = 0;
createInterface({input: child.stdout}).on('line', line => {
  let reply;
  try { reply = JSON.parse(line); } catch { return; }
  const handler = pending.get(reply.id);
  if (handler) {
    pending.delete(reply.id);
    handler.resolve(reply);
  }
});
child.on('exit', (code) => {
  for (const handler of pending.values()) handler.reject(new Error('Fixture bridge exited ' + code));
  pending.clear();
});
function forward(message) {
  return new Promise((resolve, reject) => {
    const id = ++sequence;
    pending.set(id, {resolve, reject});
    child.stdin.write(JSON.stringify({id, ...message}) + '\n');
  });
}
async function prepareBrowser(browser, width) {
  const context = await browser.newContext({
    viewport: { width, height: 900 }, timezoneId: 'America/Los_Angeles',
  });
  await context.route('**/*', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.origin !== origin) return route.abort();
    const allHeaders = await req.allHeaders();
    const body = req.postDataBuffer()?.toString('base64');
    try {
      const {status, headers, body: data} = await forward({path: url.pathname + url.search, method: req.method(), headers: allHeaders, body});
      if (url.pathname.startsWith('/api/') && req.method() === 'POST') {
        assert.ok(allHeaders['x-csrf-token']);
        assert.match(allHeaders['idempotency-key'], /^[0-9a-f]{32}$/);
        operations.push({endpoint: url.pathname.split('/').at(-1), status});
        if (status >= 400) console.error('API refused:', url.pathname, status, JSON.parse(Buffer.from(data, 'base64')).error);
      }
      await route.fulfill({status, headers, body: Buffer.from(data, 'base64')});
    } catch (error) {
      errors.push(error.message);
      await route.abort();
    }
  });
  const page = await context.newPage();
  page.setDefaultTimeout(12000);
  page.on('pageerror', error => errors.push(error.message));
  page.on('dialog', dialog => dialog.accept());
  return {context, page};
}
async function login(page, username) {
  await page.goto(origin + '/login');
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password').fill(testPassword);
  await page.getByRole('button', {name: 'Sign in'}).click();
  await page.waitForURL(origin + '/');
  assert.equal(await page.locator('.account-summary strong').textContent(), username);
}
async function recovery(page) {
  await page.goto(origin + '/recovery');
  await page.getByRole('heading', {name: 'Mumbai'}).first().waitFor();
}

async function checkIndianTimes(page) {
  const evidence = await page.evaluate(() => {
    const expires = "2026-12-31T18:30:01.000Z";
    const plan = {state: "APPROVED", approval: {expires_at: expires}};
    const offset = approvalClockOffset;
    syncApprovalClock("2026-12-31T18:29:55.000Z");
    const before = planDisplayState(plan);
    syncApprovalClock(expires);
    const atExpiry = planDisplayState(plan);
    approvalClockOffset = offset;
    let invalidDate;
    try { inputTime("2026-02-30T09:00"); } catch (error) { invalidDate = error.message; }
    return {
      nextYear: formatDate("2026-12-31T18:30:00.000Z"),
      nested: formatValue({observed_at: "2026-01-08T18:29:59.955123+00:00"}),
      editedField: datetimeField("earliest_at", "Earliest likely start", expires).field.value,
      input: inputTime("2027-01-01T00:00"),
      inputWithSeconds: inputTime("2027-01-01T00:00:03"),
      leap: formatDate("2024-02-29T18:30:00Z"),
      before, atExpiry, invalidDate,
    };
  });
  assert.deepEqual(evidence, {
    nextYear: '2027-01-01 00:00:00 IST',
    nested: 'Observed at 2026-01-08 23:59:59 IST',
    editedField: '2027-01-01T00:00:01',
    input: '2026-12-31T18:30:00.000Z',
    inputWithSeconds: '2026-12-31T18:30:03.000Z',
    leap: '2024-03-01 00:00:00 IST',
    before: 'APPROVED', atExpiry: 'APPROVAL_EXPIRED',
    invalidDate: 'Enter a valid incident start time in IST.',
  });
}

async function checkOverview(page, width) {
  const overview = page.locator(".overview-charts");
  await overview.getByText("Fresh at refresh", { exact: false }).waitFor();
  const mumbai = overview.locator("#overview-backups li").filter({ hasText: "Mumbai" });
  assert.equal(await mumbai.locator("strong").textContent(), "1");
  assert.equal(await mumbai.locator(".overview-fill").evaluate((bar) => bar.style.width), "100%");
  assert.ok(await overview.locator("#overview-risk li").filter({ hasText: "Delhi" })
    .getByText("No reading", { exact: true }).isVisible());
  for (const status of ["Restored", "Blocked"]) {
    const row = overview.locator("#overview-recovery li").filter({ hasText: status });
    assert.equal(await row.locator("strong").textContent(), "1");
  }
  const selector = page.getByLabel("Branch", { exact: true });
  await selector.selectOption("bangalore");
  await overview.getByText("Recorded values (2)").click();
  assert.ok(await overview.getByRole("columnheader", { name: "Recorded (IST)" }).isVisible());
  assert.equal(await overview.locator("#overview-trend tbody tr").count(), 2);
  await selector.selectOption("delhi");
  assert.ok(await overview.getByText("No host readings recorded for this branch.").isVisible());
  await selector.selectOption("bangalore");
  const canvas = overview.locator("canvas");
  await canvas.waitFor();
  assert.ok(await canvas.evaluate((node) => node.width >= node.clientWidth && node.clientWidth > 0));
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
  const target = process.env.CLOUDDR_OVERVIEW_SCREENSHOTS;
  if (target && [390, 1440].includes(width)) {
    await mkdir(target, { recursive: true });
    await overview.screenshot({ path: join(target, `overview-${width}.png`) });
  }
}
async function practiceFiles(browser) {
  const operator = await prepareBrowser(browser, 1440);
  const approver = await prepareBrowser(browser, 840);
  const op = operator.page;
  const ap = approver.page;
  await op.clock.install();
  const target = process.env.CLOUDDR_PRACTICE_SCREENSHOTS;
  if (target) await mkdir(target, { recursive: true });
  const isReady = page => page.locator('#practice-workspace:not([aria-busy])').waitFor();
  const click = async (page, name) => {
    await isReady(page);
    await page.getByRole('button', { name, exact: true }).click();
    await isReady(page);
  };
  await login(op, 'testoperator');
  await op.getByRole('link', { name: 'Practice Files' }).click();
  const start = op.getByRole('button', { name: 'Start new practice run' });
  await start.waitFor();
  await op.locator('#practice-run-select:enabled').waitFor();
  await start.click();
  await op.getByRole('heading', { name: 'Source files' }).waitFor();
  await isReady(op);
  await op.getByLabel('Practice file name').fill('student-demo.txt');
  await op.getByLabel('Plain text').fill('<b>A harmless note</b>');
  await click(op, 'Save practice file');
  await op.locator('#practice-file pre').getByText('<b>A harmless note</b>', { exact: true }).waitFor();
  assert.equal(await op.locator('#practice-file pre b').count(), 0);
  await click(op, 'Collect telemetry');
  await click(op, 'Collect telemetry');
  await click(op, 'Create earlier backup');
  await op.locator('#practice-next').getByText(/age naturally/).waitFor();
  await forward({ advance_practice_seconds: 665 });
  await click(op, 'Refresh status');
  await click(op, 'Collect telemetry');
  await click(op, 'Create newer backup');
  await click(op, 'Apply harmless change pattern');
  await click(op, 'Collect telemetry');
  await op.getByText(/recorded a risk alert/).waitFor();
  await op.getByText('Observed file names', { exact: true }).click();
  assert.ok(await op.getByText('note-11.txt → reviewed-11.txt', { exact: false }).isVisible());
  await click(op, 'Ask Backup Agent');
  await op.getByRole('heading', { name: 'Hyderabad · Request review' }).waitFor();
  if (target) await op.locator('#practice-evidence').screenshot({ path: join(target, 'practice-detection-local.png') });
  await click(op, 'Record practice incident');
  await click(op, 'Assess recovery points');
  await op.locator('#practice-plan').getByText('Candidate evidence', { exact: true }).click();
  assert.ok(await op.locator('#practice-plan').getByText(/at or after the conservative incident cutoff/).isVisible());
  await click(op, 'Stage and verify');
  await login(ap, 'testapprover');
  await ap.getByRole('link', { name: 'Practice Files' }).click();
  await ap.getByRole('button', { name: 'Approve this plan' }).waitFor();
  await click(ap, 'Approve this plan');
  await click(op, 'Refresh status');
  await op.getByRole('button', { name: 'Restore approved plan' }).waitFor();
  const comparisonSelect = op.getByLabel('Verified stage or restore');
  const selectedPlan = await comparisonSelect.inputValue();
  assert.ok(selectedPlan);
  assert.match(await comparisonSelect.locator('option:checked').textContent(), /^Approved · /);
  await op.clock.fastForward(901_000);
  await op.locator('#practice-plan .entry-heading').getByText('Approval expired', { exact: true }).waitFor();
  assert.equal(await comparisonSelect.inputValue(), selectedPlan);
  assert.match(await comparisonSelect.locator('option:checked').textContent(), /^Approval expired · /);
  await op.locator('#practice-plan').getByText('Approval record', { exact: true }).click();
  await op.locator('#practice-plan details[open]').getByText('Approval expired', { exact: true }).waitFor();
  assert.equal(await op.getByRole('button', { name: 'Restore approved plan' }).count(), 0);
  await op.locator('#practice-next').getByText(/Ask a separate Approver/).waitFor();
  await forward({ advance_practice_seconds: 901 });
  await click(ap, 'Refresh status');
  await ap.locator('#practice-plan .entry-heading').getByText('Approval expired', { exact: true }).waitFor();
  await click(ap, 'Renew approval');
  await click(op, 'Refresh status');
  assert.equal(await comparisonSelect.inputValue(), selectedPlan);
  assert.match(await comparisonSelect.locator('option:checked').textContent(), /^Approved · /);
  await click(op, 'Restore approved plan');
  assert.match(await comparisonSelect.locator('option:checked').textContent(), /^Restored · /);
  await click(op, 'Verify and compare file');
  await op.getByText('The restored bytes match the exact backup version.').waitFor();
  if (target) await op.locator('#practice-comparison').screenshot({ path: join(target, 'practice-compare-local.png') });
  for (const client of [operator, approver]) await client.context.close();
  return 'Passed two-profile workflow, approval expiry and renewal, safe rendering, detection and restored-byte comparison';
}
async function main() {
  let browser;
  const reports = [];
  let alertLatencyMs;
  try {
    browser = await chromium.launch({executablePath: process.env.CLOUDDR_CHROME || undefined,
      args: ['--disable-background-networking', '--host-resolver-rules=MAP * ~NOTFOUND',
        '--disk-cache-size=1', '--media-cache-size=1', '--disable-gpu-shader-disk-cache']});
    if (process.env.CLOUDDR_PRACTICE_ONLY === '1') {
      const practice = await practiceFiles(browser);
      assert.equal(errors.length, 0, errors.join('\n'));
      console.log(JSON.stringify({ practice, operations, jsErrors: errors }, null, 2));
      return;
    }
    const operator = await prepareBrowser(browser, 390);
    const approver = await prepareBrowser(browser, 768);
    await login(operator.page, 'testoperator');
    await checkIndianTimes(operator.page);
    await operator.page.locator("#overview-risk").getByText("No reading", { exact: true }).first().waitFor();
    assert.equal(await operator.page.locator("#overview-risk").getByText("No reading", { exact: true }).count(), 5);
    assert.equal(await operator.page.locator("#overview-backups strong").allTextContents().then(x => x.join(",")), "0,0,0,0,0");
    assert.ok(await operator.page.locator("#overview-recovery").getByText("No recovery plans recorded.").isVisible());
    await operator.page.goto(origin + '/risk-analysis');
    await operator.page.locator('#collect-form select').selectOption('bangalore');
    await operator.page.getByRole('button', {name: 'Collect telemetry'}).click();
    await operator.page.getByText('Telemetry recorded.', {exact: true}).waitFor();
    const data = 'requests,bytes\n' + Array.from({length: 12}, (_, i) => (i + 1) + ',' + (i + 11)).join('\n') + '\n';
    await operator.page.locator('#csv-form select[name=branch]').selectOption('bangalore');
    await operator.page.locator('input[name=cyber_csv]').setInputFiles({
      name: 'synthetic-counts.csv', mimeType: 'text/csv', buffer: Buffer.from(data)
    });
    await operator.page.getByRole('button', {name: 'Analyze file'}).click();
    await operator.page.getByText('Uploaded batch, in-sample diagnostic', {exact: true}).waitFor();
    await operator.page.locator('#collect-form select').selectOption('bangalore');
    await operator.page.getByRole('button', {name: 'Collect telemetry'}).click();
    await operator.page.getByText('Telemetry recorded.', {exact: true}).waitFor();
    const telemetry = operator.page.locator('#risk-telemetry > ul > li').filter({has: operator.page.getByRole('heading', {name: 'Bangalore', exact: true})});
    await telemetry.getByText('Cyber evidence', {exact: true}).click();
    assert.ok(await telemetry.getByText(/operator-uploaded, in-sample signals/).isVisible());
    await telemetry.getByText('File anomaly assessment', {exact: true}).click();
    assert.ok(await telemetry.getByText('measured synthetic demo fixtures', {exact: true}).isVisible());
    await operator.page.goto(origin + '/recovery');
    const backup = operator.page.locator('#backup-form');
    await backup.getByLabel('Branch').selectOption('mumbai');
    await backup.getByRole('button', {name: 'Create backup'}).click();
    await operator.page.getByText('Backup catalog updated.', {exact: true}).waitFor();
    const ledger = operator.page.locator('#recovery-backup-decisions');
    await ledger.getByRole('heading', {name: 'Mumbai · Create verified backup', exact: true}).waitFor();
    assert.ok(await ledger.getByText('Published', {exact: true}).isVisible());
    const incident = operator.page.locator('#incident-form');
    await incident.getByLabel('Branch').selectOption('mumbai');
    await incident.getByLabel('Incident type').selectOption('accidental_loss');
    const incidentInstant = new Date(Date.now() + 2000);
    const local = new Date(incidentInstant.getTime() + 330 * 60_000)
      .toISOString().slice(0, 19).replace(/:00$/, '');
    await incident.getByLabel('Earliest likely start (IST)').fill(local);
    await incident.getByLabel('Latest likely start (IST)').fill(local);
    await new Promise(resolve => setTimeout(resolve, Math.max(0, +incidentInstant - Date.now() + 100)));
    const postedIncident = operator.page.waitForRequest(request =>
      request.url() === origin + '/api/incidents' && request.method() === 'POST');
    await incident.getByRole('button', {name: 'Record incident'}).click();
    const utcInstant = incidentInstant.toISOString().slice(0, 19) + '.000Z';
    const postedWindow = (await postedIncident).postDataJSON();
    assert.equal(postedWindow.earliest_at, utcInstant);
    assert.equal(postedWindow.latest_at, utcInstant);
    await operator.page.getByText('Incident recorded.', {exact: true}).waitFor();
    await operator.page.getByLabel('Ranking preference').selectOption('cost');
    await operator.page.getByRole('button', {name: 'Assess recovery points'}).click();
    await operator.page.getByText('Recovery assessment recorded.', {exact: true}).waitFor();
    const plan = operator.page.locator('#recovery-plans > ul > li').first();
    await plan.getByText('Plan evidence and reports', {exact: true}).click();
    await plan.getByText('Policy evidence', {exact: true}).click();
    assert.ok(await plan.getByText('Safety-only policy (shadow)', {exact: true}).isVisible());
    assert.equal(await plan.locator('dt').filter({hasText: 'Ranking preference'}).locator('xpath=following-sibling::dd').textContent(), 'Cost');
    await plan.getByText('Incident window used by the plan', {exact: true}).click();
    assert.ok(await plan.getByText('Simulated exercise', {exact: true}).isVisible());
    await plan.getByText('Candidate evidence', {exact: true}).click();
    await plan.getByText('Estimated cost components', {exact: true}).click();
    assert.ok(await plan.getByText('Compute', {exact: true}).isVisible());
    await plan.getByText('Weighted score components', {exact: true}).click();
    assert.equal(await operator.page.evaluate(() => document.documentElement.scrollWidth), 390);
    assert.equal(await operator.page.getByRole('button', {name: 'Approve this plan'}).count(), 0);
    await operator.page.getByRole('button', {name: 'Stage and verify'}).click();
    await operator.page.getByText('Staged', {exact: true}).waitFor();
    await login(approver.page, 'testapprover');
    await recovery(approver.page);
    assert.equal(await approver.page.getByRole('button', {name: 'Create backup'}).isVisible(), false);
    await approver.page.getByRole('button', {name: 'Approve this plan'}).click();
    await approver.page.getByText('Approved', {exact: true}).waitFor();
    await operator.page.getByRole('button', {name: 'Refresh status'}).click();
    await operator.page.getByRole('button', {name: 'Restore approved plan'}).click();
    await operator.page.getByText('Restored', {exact: true}).waitFor();
    const observer = await prepareBrowser(browser, 1440);
    await login(observer.page, 'testapprover');
    const alertResponse = observer.page.waitForResponse(info => info.url() === origin + '/api/alerts', {timeout: 14000});
    const failed = operator.page.locator('#incident-form');
    await failed.getByLabel('Branch').selectOption('chennai');
    await failed.getByLabel('Incident type').selectOption('dependency_failure');
    await failed.getByLabel('Earliest likely start').fill(local);
    await failed.getByRole('button', {name: 'Record incident'}).click();
    await operator.page.getByText('Incident recorded.', {exact: true}).waitFor();
    const planSelect = operator.page.locator('#assessment-incident');
    for (const option of await planSelect.locator('option').all()) {
      if ((await option.textContent()).startsWith('Chennai')) {
        await planSelect.selectOption(await option.getAttribute('value'));
        break;
      }
    }
    await operator.page.getByRole('button', {name: 'Assess recovery points'}).click();
    await operator.page.getByText('Recovery assessment recorded.', {exact: true}).waitFor();
    const alertStart = performance.now();
    assert.equal((await alertResponse).status(), 200);
    await observer.page.getByText(/Latest blocked plan: Chennai/).waitFor({timeout: 12000});
    alertLatencyMs = Math.round(performance.now() - alertStart);
    await observer.page.getByRole('button', {name: 'View alerts'}).click();
    await observer.page.getByRole('tab', {name: 'Alerts', selected: true}).waitFor();
    await observer.context.close();
    await operator.page.setViewportSize({ width: 320, height: 900 });
    await operator.page.goto(origin + '/', { waitUntil: 'networkidle' });
    await checkOverview(operator.page, 320);
    await operator.page.setViewportSize({ width: 390, height: 900 });
    for (const width of [390, 768, 1440]) {
      const client = width === 390 ? operator : width === 768 ? approver : await prepareBrowser(browser, width);
      if (width === 1440) await login(client.page, 'testoperator');
      for (const path of ['/', '/risk-analysis', '/ai-detection', '/recovery', '/recovery-results']) {
        const response = await client.page.goto(origin + path, {waitUntil: 'networkidle'});
        assert.equal(response.status(), 200);
        const dimensions = await client.page.evaluate(() => ({ viewport: innerWidth, body: document.documentElement.scrollWidth }));
        assert.ok(dimensions.body <= dimensions.viewport, path + ' overflows at ' + width + ': ' + JSON.stringify(dimensions));
        if (path === '/') {
          await checkOverview(client.page, width);
          const tab = client.page.getByRole('tab', {name: 'Overview'});
          assert.equal(await client.page.getByRole('tab').count(), 6);
          await tab.focus();
          await tab.press('ArrowRight');
          assert.equal(await client.page.getByRole('tab', {name: 'Telemetry'}).getAttribute('aria-selected'), 'true');
        }
        if (path === '/ai-detection') {
          for (const detector of ['Isolation Forest', 'Deterministic rules', 'Hybrid']) {
            const score = client.page.locator('#ai-evaluation .entry').filter({has: client.page.getByRole('heading', {name: detector, exact: true})});
            assert.ok(await score.getByText('False-positive rate', {exact: true}).isVisible());
            assert.match(await score.locator('dt').filter({hasText: '95th-percentile prediction latency'}).locator('xpath=following-sibling::dd').textContent(), /\d\s*ms$/);
          }
          assert.ok(await client.page.getByText('Dataset version', {exact: true}).isVisible());
          await client.page.getByText('Phase 2 results on a separate dataset', {exact: true}).click();
          assert.ok(await client.page.getByText('Synthetic paired snapshots only', {exact: true}).isVisible());
        }
        if (path === '/recovery-results') {
          const report = client.page.locator('#recovery-results > ul > li').filter({hasText: 'SHA-256 verified'});
          assert.ok(await report.isVisible());
          assert.ok(await report.getByText('Yes', {exact: true}).isVisible());
          assert.ok(await report.getByText('Measured restore time', {exact: true}).isVisible());
          assert.ok(await report.getByText('Estimated recovery time', {exact: true}).isVisible());
          assert.ok(await report.getByText('Estimated data loss', {exact: true}).isVisible());
          assert.match(await report.locator('dt').filter({hasText: /^Estimated cost$/}).locator('xpath=following-sibling::dd').textContent(), /\d\s*USD$/);
          assert.ok(await report.getByText('300 s', {exact: true}).isVisible());
          assert.ok(await report.getByText('240 min', {exact: true}).isVisible());
          for (const label of ['Latest backup', 'Safety-only recovery', 'Safety-constrained ranking']) {
            assert.ok(await client.page.locator('#recovery-comparison').getByRole('heading', {name: label, exact: true}).isVisible());
          }
          await client.page.getByText('Estimates for the same eligible cases', {exact: true}).click();
          assert.ok(await client.page.getByText('Shared eligible cases', {exact: true}).isVisible());
        }
        reports.push({width, path, ...dimensions});
      }
      await client.context.close();
    }
    assert.equal(errors.length, 0, errors.join('\n'));
    assert.deepEqual(operations, [
      {endpoint: 'monitor', status: 201}, {endpoint: 'csv', status: 200}, {endpoint: 'monitor', status: 201},
      {endpoint: 'backups', status: 201},
      {endpoint: 'incidents', status: 201}, {endpoint: 'plans', status: 201},
      {endpoint: 'stage', status: 200}, {endpoint: 'approve', status: 200}, {endpoint: 'restore', status: 200},
      {endpoint: 'incidents', status: 201}, {endpoint: 'plans', status: 201},
    ]);
    const practice = process.env.CLOUDDR_PRACTICE_UI === '1' ? await practiceFiles(browser) : undefined;
    assert.equal(errors.length, 0, errors.join('\n'));
    console.log(JSON.stringify({provider: 'real disposable local filesystem', workflowOperations: operations, alertLatencyMs, renderChecks: reports, practice, jsErrors: errors}, null, 2));
  } finally {
    await browser?.close();
    child.stdin.end();
  }
}
main().catch(error => {console.error(error); process.exitCode = 1});
