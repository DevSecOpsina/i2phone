// Local-only integration: two browser VTun nodes exchange TCP bytes. No host
// listener is used by the browser nodes; the fixture provides WSS peering.
const { spawn } = require('node:child_process');
const { createServer } = require('node:http');
const { createReadStream } = require('node:fs');
const { createInterface } = require('node:readline');
const path = require('node:path');
const { chromium } = require('playwright-core');
const root = path.resolve(__dirname, '..');
const fixturePath = process.env.YGG_FIXTURE || path.join(root, 'target/ygg-fixture');
const artifacts = process.env.YGG_ARTIFACTS || path.join(root, 'target/ygg-pkg');

(async () => {
  const fixture = spawn(fixturePath, [], {stdio:['ignore','pipe','pipe']});
  let server, browser;
  try {
    fixture.stderr.on('data', () => {});
    const lines = createInterface({input:fixture.stdout})[Symbol.asyncIterator]();
    let timer;
    let first;
    try {
      first = await Promise.race([lines.next(), new Promise((_, reject) => { timer = setTimeout(() => reject(Error('fixture timeout')), 15000); })]);
    } finally { clearTimeout(timer); }
    if (first.done) throw Error('fixture exited before becoming ready');
    const info = JSON.parse(first.value);
    const files = {
      '/ygg-wasm.js': path.join(root, 'ui/ygg-wasm.js'),
      '/worker.js': path.join(root, 'scripts/ygg-test-inbound-worker.js'),
      '/ygg-wasm/wasm_exec.js': path.join(artifacts, 'wasm_exec.js'),
      '/ygg-wasm/ygg.wasm': path.join(artifacts, 'ygg.wasm'),
    };
    server = createServer((req,res) => {
      if (req.url === '/') { res.writeHead(200, {'Content-Type':'text/html'}).end('<!doctype html><title>Local VTun test</title>'); return; }
      const file=files[req.url]; if (!file) { res.writeHead(404).end(); return; }
      res.writeHead(200, {'Content-Type':file.endsWith('.wasm')?'application/wasm':'text/javascript'});
      createReadStream(file).on('error', error=>res.destroy(error)).pipe(res);
    });
    await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
    browser = await chromium.launch({args:[`--ignore-certificate-errors-spki-list=${info.spki}`]});
    const page = await browser.newPage();
    await page.goto(`http://127.0.0.1:${server.address().port}/`);
    const result = await page.evaluate(peer => new Promise((resolve,reject) => {
      const server = new Worker('/worker.js',{type:'module'}), client = new Worker('/worker.js',{type:'module'});
      let serverReady, clientReady, accepted = false, bytes = 0, stopped = 0, restarting = false;
      const timer = setTimeout(() => done(Error('inbound test timed out')),90000);
      function done(error, result) { clearTimeout(timer); server.terminate(); client.terminate(); error ? reject(error) : resolve(result); }
      function handle(role, event) {
        const m=event.data;
        if (m.type === 'error') return done(Error(m.error));
        if (m.type === 'ready') {
          if (restarting && role === 'server') {
            if (m.endpoint === serverReady) return done(Error('restarted listener reused its old endpoint'));
            server.postMessage({type:'stop'});
            return;
          }
          if (role === 'server') serverReady=m.endpoint; else clientReady=m.endpoint;
          if (serverReady && clientReady) client.postMessage({type:'dial',endpoint:serverReady});
        }
        if (m.type === 'accepted') accepted=true;
        if (m.type === 'complete') {
          if (!accepted) return done(Error('listener did not report incoming socket'));
          bytes=m.bytes;
          server.postMessage({type:'stop'}); client.postMessage({type:'stop'});
        }
        if (m.type === 'stopped') {
          stopped++;
          if (stopped === 2) { restarting = true; server.postMessage({type:'abort-start',peer}); }
          if (stopped === 3) done(null,{bytes,serverEndpoint:serverReady,clientEndpoint:clientReady});
        }
        if (m.type === 'aborted' && role === 'server') server.postMessage({type:'start',role:'listener',peer});
      }
      server.onmessage = event=>handle('server',event); client.onmessage=event=>handle('client',event);
      server.onerror=event=>done(Error(event.message)); client.onerror=event=>done(Error(event.message));
      server.postMessage({type:'start',role:'listener',peer}); client.postMessage({type:'start',role:'dialer',peer});
    }), info.peer);
    const port = Number(result.serverEndpoint.match(/\]:(\d+)$/)?.[1]);
    if (result.bytes !== 98321 || port < 49152 || port > 65535 || result.serverEndpoint === result.clientEndpoint) throw Error('invalid listener result');
    console.log(JSON.stringify({bytes:result.bytes,randomHighPort:true,distinctYggNodes:true,firstBytesRetained:true,
      pendingAcceptCancelled:true,abortedStartCleaned:true,restartSucceeded:true}));
  } finally {
    if (browser) await browser.close();
    if (server) await new Promise(resolve=>server.close(resolve));
    fixture.kill('SIGINT');
  }
})().catch(e=>{console.error(e.message);process.exitCode=1;});
