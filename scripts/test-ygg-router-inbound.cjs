// Real two-worker Ygg/NTCP2 integration; requires a test-only Rust observer
// build that instruments start_phone_network, and a fresh public RI snapshot.
const { spawn, spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');
const { chromium } = require('playwright-core');
const root = path.resolve(__dirname, '..');
const fixturePath = process.env.YGG_FIXTURE || path.join(root, 'target/ygg-fixture');
const carrierPkg = process.env.YGG_ARTIFACTS || path.join(root, 'target/ygg-pkg');
const routerPkg = process.env.I2PHONE_ROUTER_PKG || path.join(root, 'target/ygg-router-test-pkg');
const snapshotSource = process.env.YGG_BOOTSTRAP_SNAPSHOT;
if (!snapshotSource) throw Error('Set YGG_BOOTSTRAP_SNAPSHOT to a fresh RI archive');

function snapshot(source, output, ri) {
  const args = [path.join(root, 'scripts/test-ygg-snapshot.py'), '--source', source, '--out', output];
  if (ri) args.push('--browser-ri', ri);
  const result = spawnSync('python3', args, {encoding:'utf8'});
  if (result.status !== 0) throw Error(`snapshot build failed: ${result.stderr}`);
  return createHash('sha256').update(fs.readFileSync(output)).digest('hex');
}

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'i2phone-ygg-pair-'));
  let fixture, server, browser;
  try {
    const snapshotA = path.join(dir, 'a.tar.gz');
    const snapshotB = path.join(dir, 'b.tar.gz');
    const firstHash = snapshot(snapshotSource, snapshotA);
    fixture = spawn(fixturePath, [], {stdio:['ignore','pipe','pipe']});
    fixture.stderr.on('data', data => process.stderr.write(`fixture: ${data}`));
    const lines = readline.createInterface({input:fixture.stdout})[Symbol.asyncIterator]();
    const first = await lines.next();
    if (first.done) throw Error('Ygg fixture exited');
    const info = JSON.parse(first.value);
    if (!/^wss:\/\/127\.0\.0\.1:\d+\/ygg$/.test(info.peer)) throw Error('fixture did not bind loopback');
    server = http.createServer((req, res) => {
      if (req.method === 'POST' && req.url === '/snapshot-b') {
        const chunks = []; let size = 0;
        req.on('data', chunk => { size += chunk.length; if (size > 16384) req.destroy(); else chunks.push(chunk); });
        req.on('end', () => {
          try {
            const ri = path.join(dir, 'browser-router-info.dat');
            fs.writeFileSync(ri, Buffer.concat(chunks));
            const sha256 = snapshot(snapshotSource, snapshotB, ri);
            res.writeHead(200, {'Content-Type':'application/json'}); res.end(JSON.stringify({sha256}));
          } catch (error) { res.writeHead(500); res.end(String(error)); }
        });
        return;
      }
      if (req.url === '/') { res.writeHead(200, {'Content-Type':'text/html'}); res.end('<!doctype html><title>Ygg pair</title>'); return; }
      const files = {
        '/a.tar.gz': snapshotA, '/b.tar.gz': snapshotB,
        '/ygg-wasm.js': path.join(root, 'ui/ygg-wasm.js'),
        '/test-ygg-router-worker.js': path.join(root, 'scripts/test-ygg-router-worker.js'),
        '/router/i2phone_router.js': path.join(routerPkg, 'i2phone_router.js'),
        '/router/i2phone_router_bg.wasm': path.join(routerPkg, 'i2phone_router_bg.wasm'),
        '/ygg-wasm/wasm_exec.js': path.join(carrierPkg, 'wasm_exec.js'),
        '/ygg-wasm/ygg.wasm': path.join(carrierPkg, 'ygg.wasm'),
      };
      const snippet = /^\/router\/snippets\/[a-zA-Z0-9_/-]+\.js$/.test(req.url) ? path.join(routerPkg, req.url.slice('/router/'.length)) : null;
      const file = files[req.url] || snippet;
      if (!file) { res.writeHead(404); res.end(); return; }
      res.writeHead(200, {'Content-Type':file.endsWith('.wasm')?'application/wasm':file.endsWith('.js')?'text/javascript':'application/gzip'});
      fs.createReadStream(file).on('error', error => res.destroy(error)).pipe(res);
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const origin = `http://127.0.0.1:${server.address().port}`;
    browser = await chromium.launch({args:[`--ignore-certificate-errors-spki-list=${info.spki}`], ...(process.env.CHROMIUM_PATH ? {executablePath:process.env.CHROMIUM_PATH} : {})});
    const page = await browser.newPage();
    page.on('console', message => { if (message.type() === 'error') console.error(message.text()); });
    await page.goto(origin);
    const result = await page.evaluate(async ({peer, firstHash}) => {
      const workers = [new Worker('/test-ygg-router-worker.js', {type:'module'}), new Worker('/test-ygg-router-worker.js', {type:'module'})];
      const received = [[], []];
      try {
        return await new Promise((resolve, reject) => {
          const timeout = setTimeout(() => reject(Error(`timed out: ${JSON.stringify(received)}`)), 90000);
          let secondStarted = false;
          let stopping = false;
          let receiverStopping = false;
          let receiverEndpoint;
          workers.forEach((worker, index) => {
            worker.onerror = event => { clearTimeout(timeout); reject(Error(event.message)); };
            worker.onmessage = async ({data}) => {
              if (data.type !== 'routerInfo') received[index].push(data);
              if (data.type === 'stopError') { clearTimeout(timeout); reject(Error(`worker ${index} stop: ${data.error}`)); return; }
              if (data.type === 'error' && !stopping) { clearTimeout(timeout); reject(Error(`worker ${index}: ${data.error}`)); return; }
              if (index === 0 && data.type === 'routerInfo' && !secondStarted) {
                secondStarted = true;
                receiverEndpoint = data.endpoint;
                const response = await fetch('/snapshot-b', {method:'POST', body:Uint8Array.from(data.bytes)});
                if (!response.ok) { clearTimeout(timeout); reject(Error(await response.text())); return; }
                const {sha256} = await response.json();
                workers[1].postMessage({op:'start', peer, snapshotUrl:`${location.origin}/b.tar.gz`, sha256, explicitDial:true});
              }
              const firstMetrics = received[0].filter(item => item.type === 'metrics').at(-1)?.metrics;
              const secondMetrics = received[1].filter(item => item.type === 'metrics').at(-1)?.metrics;
              const dialedReceiver = received[1].some(item => item.type === 'dial' && item.endpoint === receiverEndpoint);
              if (!stopping && dialedReceiver && firstMetrics?.inbound > 0 && firstMetrics.handshake > 0 && firstMetrics.blocks > 0 && firstMetrics.i2np > 0 && secondMetrics?.handshake > 0 && secondMetrics.blocks > 0 && secondMetrics.i2np > 0) {
                stopping = true;
                workers[1].postMessage({op:'stop'});
              }
              const peerClosed = received[0].some(item => item.type === 'socketClosed' && item.direction === 'incoming');
              if (stopping && !receiverStopping && peerClosed && received[1].some(item => item.type === 'stopped')) {
                receiverStopping = true;
                workers[0].postMessage({op:'stop'});
              }
              if (stopping && received.every(items => items.some(item => item.type === 'stopped'))) {
                clearTimeout(timeout);
                resolve({dialedReceiver, receiver:firstMetrics, initiator:secondMetrics, peerClosed, startup:received.map(items => items.find(item => item.type === 'stopped').startup)});
              }
            };
          });
          workers[0].postMessage({op:'start', peer, snapshotUrl:`${location.origin}/a.tar.gz`, sha256:firstHash});
        });
      } finally { workers.forEach(worker => worker.terminate()); }
    }, {peer:info.peer, firstHash});
    console.log(JSON.stringify(result));
  } finally {
    if (browser) await browser.close();
    if (server) await new Promise(resolve => server.close(resolve));
    if (fixture && fixture.exitCode === null) { fixture.kill('SIGINT'); await new Promise(resolve => fixture.once('exit', resolve)); }
    fs.rmSync(dir, {recursive:true, force:true});
  }
}
main().catch(error => { console.error(error); process.exitCode=1; });
