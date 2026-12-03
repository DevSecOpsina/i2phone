// Local-only integration: real browser carrier <-> Yggdrasil peer <-> VTun TCP echo.
// Build fixture: python3 scripts/test-ygg-build-fixture.py --source /path/to/pinned/ygg
// Build carrier: python3 scripts/ygg-build.py --out target/ygg-pkg
// For --ntcp2 build target/browser-router-pkg, install i2pd and Python cryptography,
// and set YGG_BOOTSTRAP_SNAPSHOT to a fresh public RouterInfo archive.
// Run: YGG_BROWSERS=chromium,firefox,webkit node scripts/test-ygg-browser.cjs --ntcp2
// Set NODE_PATH to the directory containing playwright-core if not installed locally.
// Chromium trusts only the ephemeral fixture certificate's SPKI. The isolated
// Firefox/WebKit test contexts accept that self-signed certificate; this does
// not test the browser's normal certificate validation for public peers.
const { spawn, spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const readline = require('node:readline');
const os = require('node:os');
const assert = require('node:assert/strict');
const playwright = require('playwright-core');
const root = path.resolve(__dirname, '..');
const artifacts = process.env.YGG_ARTIFACTS || path.join(root, 'target/ygg-pkg');
const fixturePath = process.env.YGG_FIXTURE || path.join(root, 'target/ygg-fixture');
const requested = (process.env.YGG_BROWSERS || 'chromium').split(',');
const ntcp2 = process.argv.includes('--ntcp2');
// One independent node per connection. Keep the normal two-transport smoke test fast.
const peerCount = Number(process.env.YGG_TEST_PEERS || 2);
if (!Number.isInteger(peerCount) || peerCount < 2 || peerCount > 64) throw Error('YGG_TEST_PEERS must be between 2 and 64');
const routerPkg = process.env.I2PHONE_ROUTER_PKG || path.join(root, 'target/browser-router-pkg');
const snapshotSource = process.env.YGG_BOOTSTRAP_SNAPSHOT;
if (ntcp2 && !snapshotSource) throw Error('Set YGG_BOOTSTRAP_SNAPSHOT to a fresh public RouterInfo archive');

async function readJsonLine(process, description) {
  const lines = readline.createInterface({input:process.stdout})[Symbol.asyncIterator]();
  process._jsonLines = lines;
  return nextJsonLine(process, description);
}
async function nextJsonLine(process, description) {
  let timer;
  try {
    const item = await Promise.race([process._jsonLines.next(), new Promise((_, reject) => { timer = setTimeout(() => reject(Error(`${description} timed out`)), 20000); })]);
    if (item.done) throw Error(`${description} exited: ${process.exitCode}`);
    return JSON.parse(item.value);
  } finally { clearTimeout(timer); }
}
async function stopChild(child, signal) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  if (signal) child.kill(signal);
  await new Promise(resolve => {
    const timer = setTimeout(() => { child.kill('SIGKILL'); resolve(); }, 5000);
    child.once('exit', () => { clearTimeout(timer); resolve(); });
  });
}

async function runBrowser(requested) {
  let fixture, server, ntcpFixture, tempDir;
  const plainFixtures = [];
  try {
    let ntcpPort;
    if (ntcp2) {
      ntcpFixture = spawn('python3', [path.join(root, 'scripts/test-ygg-ntcp2.py')], {stdio:['pipe', 'pipe', 'pipe']});
      ntcpFixture.stderr.on('data', data => process.stderr.write(`ntcp2: ${data}`));
      ({port: ntcpPort} = await readJsonLine(ntcpFixture, 'NTCP2 fixture'));
      assert.ok(Number.isInteger(ntcpPort) && ntcpPort > 0 && ntcpPort <= 65535);
    }
    fixture = spawn(fixturePath, [], { stdio: ['ignore', 'pipe', 'pipe'], env: {...process.env, GOMAXPROCS: '2', ...(ntcp2 ? {I2PHONE_YGG_NTCP2_FIXTURE_PORT:String(ntcpPort)} : {})} });
    fixture.stderr.on('data', data => process.stderr.write(`fixture: ${data}`));
    const info = await readJsonLine(fixture, 'Ygg fixture');
    info.plainPeers = [];
    for (let i = 1; i < peerCount; i++) {
      const child = spawn(fixturePath, [], { stdio: ['ignore', 'pipe', 'inherit'],
        env: {...process.env, GOMAXPROCS: '2', I2PHONE_YGG_WS_FIXTURE: '1'} });
      plainFixtures.push(child);
      const {peer, endpoint} = await readJsonLine(child, 'plain WS fixture');
      assert.match(peer, /^ws:\/\/127\.0\.0\.1:\d+\/ygg\?key=[0-9a-f]{64}$/);
      info.plainPeers.push({peer, endpoint});
    }
    if (ntcp2) {
      const match = /^\[([0-9a-f:]+)\]:(\d+)$/.exec(info.ntcp2_endpoint);
      assert.ok(match && Number(match[2]) === 19992);
      ntcpFixture.stdin.write(JSON.stringify({host:match[1], port:19992}) + '\n');
      ({routerInfo:info.routerInfo} = await nextJsonLine(ntcpFixture, 'signed RouterInfo'));
      assert.ok(info.routerInfo);
      tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'i2phone-ygg-native-snapshot-'));
      const nativeInfo = path.join(tempDir, 'native.dat');
      const raw = Buffer.from(info.routerInfo, 'base64');
      const makeSnapshot = (filename, bytes) => {
        fs.writeFileSync(nativeInfo, bytes);
        const output = path.join(tempDir, filename);
        const result = spawnSync('python3', [path.join(root, 'scripts/test-ygg-snapshot.py'), '--source', snapshotSource,
          '--browser-ri', nativeInfo, '--out', output], {encoding:'utf8'});
        if (result.status !== 0) throw Error(`snapshot creation failed: ${result.stderr}`);
        return {file:output, sha256:createHash('sha256').update(fs.readFileSync(output)).digest('hex')};
      };
      const good = makeSnapshot('snapshot.tar.gz', raw);
      info.snapshotFile = good.file; info.snapshotSha256 = good.sha256;
      raw[raw.length - 1] ^= 1;
      const bad = makeSnapshot('bad-snapshot.tar.gz', raw);
      info.badSnapshotFile = bad.file; info.badSnapshotSha256 = bad.sha256;
      delete info.routerInfo;
    }
    assert.match(info.peer, /^wss:\/\/127\.0\.0\.1:\d+\/ygg$/);
    server = http.createServer((req, res) => {
      const files = {
        '/local-peer-sockets.js': path.join(root, 'ui/local-peer-sockets.js'),
        '/ygg-wasm.js': path.join(root, 'ui/ygg-wasm.js'),
        '/test-ygg-worker.js': path.join(root, 'scripts/test-ygg-worker.js'),
        '/router/i2phone_router.js': path.join(routerPkg, 'i2phone_router.js'),
        '/router/i2phone_router_bg.wasm': path.join(routerPkg, 'i2phone_router_bg.wasm'),
        '/ygg-wasm/wasm_exec.js': path.join(artifacts, 'wasm_exec.js'),
        '/ygg-wasm/ygg.wasm': path.join(artifacts, 'ygg.wasm'),
        ...(ntcp2 ? {'/snapshot.tar.gz': info.snapshotFile, '/bad-snapshot.tar.gz': info.badSnapshotFile} : {}),
      };
      if (req.url === '/') { res.writeHead(200, {'Content-Type':'text/html'}); res.end('<!doctype html><title>Ygg fixture</title>'); return; }
      const snippet = /^\/router\/snippets\/[a-zA-Z0-9_/-]+\.js$/.test(req.url)
        ? path.join(routerPkg, req.url.slice('/router/'.length)) : null;
      const file = files[req.url] || snippet;
      if (!file) { res.writeHead(404); res.end(); return; }
      res.writeHead(200, {'Content-Type':file.endsWith('.wasm')?'application/wasm':file.endsWith('.js')?'text/javascript':'application/gzip'});
      fs.createReadStream(file).on('error', error => res.destroy(error)).pipe(res);
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const origin = `http://127.0.0.1:${server.address().port}`;
    for (const name of requested) {
      if (!playwright[name]) throw Error(`Unknown browser: ${name}`);
      const launch = name === 'chromium' ? { ...(process.env.CHROMIUM_PATH ? {executablePath:process.env.CHROMIUM_PATH} : {}), args: [`--ignore-certificate-errors-spki-list=${info.spki}`] } : {};
      const browser = await playwright[name].launch(launch);
      try {
        const context = await browser.newContext(name === 'chromium' ? {} : {ignoreHTTPSErrors: true});
        const page = await context.newPage();
        page.on('console', msg => { if (msg.type() === 'error') console.error(`${name}: ${msg.text()}`); });
        page.on('pageerror', err => console.error(`${name} pageerror: ${err}`));
        await page.goto(origin, {waitUntil:'load'});
        const runWorker = bad => page.evaluate(async ({info, bad}) => {
          const { attachLocalPeerSockets } = await import('/local-peer-sockets.js');
          return new Promise((resolve, reject) => {
            const worker = new Worker('/test-ygg-worker.js', {type:'module'});
            const closeSockets = attachLocalPeerSockets(worker, info.plainPeers.map(node => node.peer));
            const stop = () => { closeSockets(); worker.terminate(); };
            const timer = setTimeout(() => { stop(); reject(Error('worker test timed out')); }, 150000);
            worker.onerror = event => { clearTimeout(timer); stop(); reject(Error(event.message)); };
            worker.onmessage = event => {
              clearTimeout(timer); stop();
              if (event.data.error) reject(Error(event.data.error)); else resolve(event.data);
            };
            worker.postMessage({...info, bad, snapshotUrl: `${location.origin}/${bad ? 'bad-snapshot.tar.gz' : 'snapshot.tar.gz'}`});
          });
        }, {info:{...info, snapshotFile:undefined, badSnapshotFile:undefined}, bad});
        if (ntcp2) assert.equal((await runWorker(true)).signatureRejected, true);
        const result = await runWorker(false);
        if (ntcp2) result.signatureRejected = true;
        console.log(JSON.stringify({browser:name, ...result}));
        await context.close();
      } finally { await browser.close(); }
    }
  } finally {
    if (server) await new Promise(resolve => server.close(resolve));
    if (ntcpFixture) ntcpFixture.stdin.end();
    await Promise.all([stopChild(fixture, 'SIGINT'), ...plainFixtures.map(child => stopChild(child, 'SIGINT')), stopChild(ntcpFixture)]);
    if (tempDir) fs.rmSync(tempDir, {recursive:true, force:true});
  }
}
(async () => {
  // Each browser gets a fresh i2pd identity and peer. The native daemon keeps
  // state about previous sessions and must not influence the next browser.
  for (const browser of requested) await runBrowser([browser]);
})().catch(err => { console.error(err); process.exitCode=1; });
