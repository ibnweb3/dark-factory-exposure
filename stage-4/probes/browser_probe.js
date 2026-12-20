// CDP-driven dashboard check (node >= 22, Edge/Chrome headless). usage: node browser_probe.js '<json spec>'
const { spawn } = require('child_process');
const fs = require('fs'), os = require('os'), path = require('path');
const spec = JSON.parse(process.argv[2]);
const fails = [];
const sleep = ms => new Promise(r => setTimeout(r, ms));
const chk = (c, m) => { if (!c) fails.push(m); };
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'edge'));
  const port = 9300 + Math.floor(Math.random() * 500);
  const br = spawn(spec.browser, ['--headless=new', '--disable-gpu', '--no-first-run', '--remote-debugging-port=' + port, '--user-data-dir=' + dir, 'about:blank'], { stdio: 'ignore' });
  let tabs;
  for (let i = 0; i < 60; i++) { try { tabs = await (await fetch(`http://127.0.0.1:${port}/json`)).json(); if (tabs.length) break; } catch (e) {} await sleep(250); }
  const tab = tabs.find(t => t.type === 'page');
  const ws = new WebSocket(tab.webSocketDebuggerUrl);
  await new Promise(r => ws.onopen = r);
  let id = 0; const pend = {}; const reqs = [];
  ws.onmessage = m => { const d = JSON.parse(m.data); if (d.id && pend[d.id]) { pend[d.id](d); delete pend[d.id]; } if (d.method === 'Network.requestWillBeSent') reqs.push(d.params.request.url); };
  const send = (method, params = {}) => new Promise(r => { const i = ++id; pend[i] = r; ws.send(JSON.stringify({ id: i, method, params })); });
  const ev = async expr => { const r = await send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true }); if (r.result.exceptionDetails) return {err: JSON.stringify(r.result.exceptionDetails).slice(0,200)}; return r.result.result.value; };
  await send('Network.enable'); await send('Page.enable');
  const H = `window.__q=(t)=>document.querySelector('[data-testid="'+t+'"]');
    window.__vis=(t)=>{const e=__q(t);if(!e)return false;const s=getComputedStyle(e);return s.display!=='none'&&s.visibility!=='hidden'&&e.getClientRects().length>0&&!e.closest('[hidden]');};
    window.__txt=(t)=>{const e=__q(t);return e?e.innerText.trim():null;};
    window.__setv=(t,v)=>{const e=__q(t);const p=e.tagName==='SELECT'?HTMLSelectElement.prototype:HTMLInputElement.prototype;Object.getOwnPropertyDescriptor(p,'value').set.call(e,v);e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}));};
    window.__rows=()=>[...document.querySelectorAll('[data-testid^="exposure-"]')].filter(e=>e.dataset.testid.indexOf('/')>0&&getComputedStyle(e).display!=='none'&&e.getClientRects().length>0);
    true`;
  const load = async () => { await send('Page.navigate', { url: spec.base + '/dashboard' }); await sleep(1200); await ev(H); };
  const click = t => ev(`__q('${t}').click()`);
  const fleetVisible = () => ev(`['summary-day','summary-open-exposures','summary-overdue','summary-exploited-open','summary-risk'].some(t=>__vis(t)) || __rows().length>0`);
  await load();
  chk(await ev(`!!__q('dashboard-token')&&!!__q('dashboard-open')&&!!__q('dashboard-refresh')&&!!__q('exposures-ecosystem')`), 'controls missing');
  chk(!(await fleetVisible()), 'fleet visible before open');
  chk(!(await ev(`__vis('dashboard-error')`)), 'error visible before any attempt');
  const opts = await ev(`[...__q('exposures-ecosystem').options].map(o=>o.value)`);
  chk(JSON.stringify([...opts].sort()) === JSON.stringify(['', 'crane', 'heron', 'plain', 'wren']), 'select options ' + JSON.stringify(opts));
  // wrong token
  await ev(`__setv('dashboard-token','wrong-token')`); await click('dashboard-open'); await sleep(1000);
  chk(await ev(`__vis('dashboard-error')`), 'no dashboard-error for wrong token');
  chk((await ev(`__txt('dashboard-error')`) || '').length > 0, 'dashboard-error has no message');
  chk(!(await fleetVisible()), 'fleet shown with wrong token');
  // right token
  await ev(`__setv('dashboard-token','${spec.ops}')`); await click('dashboard-open'); await sleep(1200);
  chk(!(await ev(`__vis('dashboard-error')`)), 'dashboard-error still visible with ops token');
  const keys = [['day','summary-day'],['open_exposures','summary-open-exposures'],['overdue','summary-overdue'],['exploited_open','summary-exploited-open'],['risk','summary-risk']];
  for (const [k, t] of keys) { chk(await ev(`__vis('${t}')`), t + ' not visible'); chk(await ev(`__txt('${t}')`) === String(spec.summary[k]), `${t}: got ${await ev(`__txt('${t}')`)} want ${spec.summary[k]}`); }
  const checkRows = async (rows, label) => {
    const n = await ev(`__q('exposures').children.length`);
    chk(n === rows.length, `${label}: rows ${n} want ${rows.length}`);
    for (const r of rows) {
      const b = `exposure-${r.deployment_id}/${r.advisory_id}`;
      chk(await ev(`!!__q(${JSON.stringify(b)})`), `${label}: row ${b} missing`);
      chk(await ev(`__txt(${JSON.stringify(b + '-package')})`) === `${r.ecosystem} ${r.package}`, `${label}: ${b} package`);
      chk(await ev(`__txt(${JSON.stringify(b + '-version')})`) === r.version, `${label}: ${b} version`);
      chk(await ev(`__txt(${JSON.stringify(b + '-due')})`) === String(r.fix_by), `${label}: ${b} due`);
      chk(await ev(`__txt(${JSON.stringify(b + '-state')})`) === r.state, `${label}: ${b} state got ${await ev(`__txt(${JSON.stringify(b + '-state')})`)} want ${r.state}`);
    }
    if (rows.length) { const order = await ev(`[...__q('exposures').children].map(e=>e.dataset.testid)`); chk(JSON.stringify(order) === JSON.stringify(rows.map(r => `exposure-${r.deployment_id}/${r.advisory_id}`)), `${label}: row order ${JSON.stringify(order).slice(0,200)}`); }
  };
  await checkRows(spec.rows_all, 'all');
  await ev(`__setv('exposures-ecosystem','crane')`); await sleep(1000);
  await checkRows(spec.rows_crane, 'crane');
  // mutate fleet, refresh keeps token + filter
  await fetch(spec.base + '/releases', { method: 'POST', headers: { Authorization: 'Bearer ' + spec.feed, 'Idempotency-Key': 'bp-' + Date.now(), 'Content-Type': 'application/json' }, body: JSON.stringify({ package: 'zz', version: '1.0.0', day: spec.new_day }) });
  await click('dashboard-refresh'); await sleep(1200);
  chk(await ev(`__txt('summary-day')`) === String(spec.new_day), 'refresh did not re-read: summary-day ' + await ev(`__txt('summary-day')`));
  chk(await ev(`__q('exposures-ecosystem').value`) === 'crane', 'refresh lost ecosystem filter');
  await checkRows(spec.rows_crane_after, 'crane after refresh');
  chk(!(await ev(`__vis('dashboard-error')`)), 'error after refresh');
  const ext = reqs.filter(u => !u.startsWith(spec.base) && !u.startsWith('data:') && !u.startsWith('about:') && !u.startsWith('blob:'));
  chk(ext.length === 0, 'external requests ' + JSON.stringify(ext.slice(0, 3)));
  ws.close(); br.kill();
  console.log(JSON.stringify({ fails }));
  process.exit(0);
})().catch(e => { console.log(JSON.stringify({ fails: ['exception ' + e] })); process.exit(0); });
