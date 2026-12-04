// Open a provisioned card in a fresh Chromium profile and dial the PBX echo service.
const { chromium } = require('playwright-core');
const assert = require('node:assert/strict');

// Installed in this test page and its phone worker so the transport under test
// still uses real WebSockets until the operator's selected fault.
function instrumentYggSockets() {
  const OriginalSocket = globalThis.WebSocket;
  const peers = new Set();
  let disconnected = false;
  let swallowFrames = false;
  globalThis.WebSocket = class extends OriginalSocket {
    constructor(url, protocols) {
      const isPeer = [protocols].flat().includes('ygg-ws');
      if (isPeer && disconnected) throw new DOMException('Test peer offline', 'NetworkError');
      super(url, protocols);
      if (isPeer) {
        peers.add(this);
        this.addEventListener('message', event => {
          if (swallowFrames) event.stopImmediatePropagation();
        }, { capture: true });
        this.addEventListener('close', () => peers.delete(this));
      }
    }
    send(data) {
      if (swallowFrames && peers.has(this)) return;
      super.send(data);
    }
  };
  globalThis.cutTestPeers = silent => {
    disconnected = true;
    swallowFrames = silent;
    const live = [...peers].filter(peer => peer.readyState === OriginalSocket.OPEN);
    if (!silent) for (const peer of live) peer.close(1000, 'test peer outage');
    return live.length;
  };
}

async function main() {
  const [url, cardFile, option] = process.argv.slice(2);
  assert.ok(url && cardFile && (!option || ['--ygg', '--cut-ygg', '--blackhole-ygg'].includes(option)),
    'Usage: node scripts/test-i2p-echo.cjs <site-url> <card-file> [--ygg | --cut-ygg | --blackhole-ygg]');
  const silent = option === '--blackhole-ygg';
  const cutYgg = option === '--cut-ygg' || silent;
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_BIN || '/usr/bin/google-chrome',
    args: ['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream'],
  });
  let page;
  try {
    page = await browser.newPage({ permissions: ['microphone'], serviceWorkers: 'block' });
    if (cutYgg) {
      await page.addInitScript(instrumentYggSockets);
      await page.context().route(new URL('worker.js', url).href, async route => {
        const response = await route.fetch();
        await route.fulfill({ response, body: `(${instrumentYggSockets.toString()})();\n${await response.text()}` });
      });
    }
    await page.addInitScript(useMarkers => {
      const probe = window.echoProbe = { mode: '', receivedFrames: 0, lanes: 0, stage: '', ygg: false, ntcp2: false,
        paths: 0, firstMarker: 0, secondMarker: 0, afterCut: false, registrationCount: 0,
        ended: 0, lastPlayback: 0, longestGap: 0 };
      const RealWorker = window.Worker;
      window.Worker = class extends RealWorker {
        constructor(...args) {
          super(...args);
          this.addEventListener('message', ({ data }) => {
            if (data.type === 'playback') {
              probe.receivedFrames += data.frames.length;
              if (useMarkers) for (const samples of data.frames) {
                const now = performance.now();
                if (probe.afterCut && probe.lastPlayback) probe.longestGap = Math.max(probe.longestGap, now - probe.lastPlayback);
                probe.lastPlayback = now;
                if (samples[0] > .015) probe.firstMarker++;
                if (samples[0] < -.015) {
                  if (!probe.secondMarker) probe.firstEcho = now;
                  probe.lastEcho = now;
                  probe.secondMarker++;
                }
              }
            }
            if (data.type === 'peer-count' && data.transport === 'hybrid') {
              Object.assign(probe, { paths: data.paths, yggLinks: data.yggLinks, torLinks: data.torLinks,
                yggLeases: data.yggLeases, torLeases: data.torLeases,
                yggOutbound: data.yggOutbound, torOutbound: data.torOutbound,
                yggLeaseNeighbors: data.yggLeaseNeighbors, torLeaseNeighbors: data.torLeaseNeighbors,
                yggOutboundNeighbors: data.yggOutboundNeighbors, torOutboundNeighbors: data.torOutboundNeighbors });
            }
            if (data.type === 'call-ended') {
              probe.ended++;
              probe.hungUp = data.reason === 'hangup';
            }
            if (data.type === 'telemetry') window.echoProbe.lanes = data.activeLanes;
            if (data.type === 'transport') {
              if (data.mode === 'live' && probe.mode !== 'live') probe.registrationCount++;
              const stage = data.boot?.stage;
              if (data.boot?.state === 'done' && (stage === 'ygg' || stage === 'ntcp2')) {
                window.echoProbe[stage] = true;
              }
              Object.assign(window.echoProbe, { mode: data.mode,
                stage: ['ygg', 'ntcp2', 'router', 'session', 'inbound', 'outbound', 'tunnels'].includes(stage) ? stage : '' });
            }
          });
        }
        postMessage(message, ...rest) {
          if (useMarkers && message?.type === 'audio') {
            // Fixed G.711 µ-law samples with opposite signs distinguish a new
            // round trip from previously buffered audio at the receiver.
            return super.postMessage({ ...message, payload: new Uint8Array(160).fill(probe.afterCut ? 0x29 : 0xa9) });
          }
          return super.postMessage(message, ...rest);
        }
      };
    }, cutYgg);
    await page.goto(url);
    if (cutYgg) await page.waitForFunction(() => window.echoProbe.paths === 2, undefined, { timeout: 300000 });
    await page.locator('#card-file').setInputFiles(cardFile);
    await page.locator('#console').waitFor({ timeout: 30000 });
    let previous = '';
    const deadline = Date.now() + 9 * 60 * 1000;
    while (Date.now() < deadline) {
      const probe = await page.evaluate(() => window.echoProbe);
      const stage = [probe.mode, probe.stage, await page.locator('#call-status').textContent()].join(' ');
      if (stage !== previous) console.log(stage);
      previous = stage;
      if (probe.mode === 'live' && probe.lanes === 16) break;
      if (probe.mode === 'loopback') {
        throw new Error('I2P connection unavailable.');
      }
      await page.waitForTimeout(1000);
    }
    assert.equal(await page.evaluate(() => window.echoProbe.mode), 'live');
    assert.equal(await page.evaluate(() => window.echoProbe.lanes), 16, 'Wait for all 16 streams before dialing');
    if (option === '--ygg') {
      const probe = await page.evaluate(() => window.echoProbe);
      assert.ok(probe.ygg && probe.ntcp2, 'A Yggdrasil peering and an authenticated NTCP2 session are required');
    }
    await page.locator('#tab-audio').click();
    await page.locator('#echo-test-button').click();
    await page.getByRole('button', { name: 'Use masked voice' }).click();
    await page.waitForFunction(() => window.echoProbe.receivedFrames > 0 &&
      document.querySelector('#call-status').textContent.startsWith('In Call'), undefined, { timeout: 60000 });
    if (cutYgg) {
      await page.waitForFunction(() => window.echoProbe.firstMarker >= 12, undefined, { timeout: 60000 });
      const worker = page.workers().find(w => new URL(w.url()).pathname.endsWith('/worker.js'));
      assert.ok(worker);
      const dropped = await worker.evaluate(silent => cutTestPeers(silent), silent) +
        await page.evaluate(silent => cutTestPeers(silent), silent);
      assert.ok(dropped > 0, 'The outage must affect an active Yggdrasil WebSocket');
      await page.evaluate(() => Object.assign(window.echoProbe, { afterCut: true, cutAt: performance.now() }));
      await page.waitForFunction(() => {
        const s = window.echoProbe;
        return s.secondMarker >= 12 && s.paths === 1 && s.yggLinks === 0 && s.torLinks > 0;
      }, undefined, { timeout: 90000 });
      const initialCount = await page.evaluate(() => window.echoProbe.secondMarker);
      await page.waitForFunction(initial => {
        const s = window.echoProbe;
        return performance.now() - s.firstEcho >= 8000 && s.secondMarker >= initial + 8 && performance.now() - s.lastEcho < 3000;
      }, initialCount, { timeout: 45000 });
      const s = await page.evaluate(() => window.echoProbe);
      assert.equal(s.registrationCount, 1, 'The original registration must survive');
      assert.equal(s.ended, 0, 'The original call must survive');
      assert.ok((await page.locator('#call-status').textContent()).startsWith('In Call'));
      console.log(`First new audio marker echoed through Tor after ${Math.round(s.firstEcho - s.cutAt)} ms. Longest observed interval between playback batches: ${Math.round(s.longestGap)} ms.`);
    }
    const result = await page.evaluate(() => window.echoProbe);
    assert.equal(result.mode, 'live');
    if (!cutYgg) assert.equal(result.lanes, 16);
    const hangupAt = Date.now();
    await page.locator('#hangup-button').click();
    await page.waitForFunction(before => window.echoProbe.ended > before, result.ended);
    assert.ok(await page.evaluate(() => window.echoProbe.hungUp), 'The handset must finish the requested hangup');
    console.log(`9196 answered over 16 live I2P streams. Played ${result.receivedFrames} audio frames. Handset finished hangup after ${Date.now() - hangupAt} ms.`);
  } catch (error) {
    // Keep diagnostics free of addresses, cards, session tokens and dialled numbers.
    const state = await page?.evaluate(() => {
      if (!window.echoProbe) return null;
      const { mode, stage, paths, lanes, yggLinks, torLinks, yggLeases, torLeases,
        yggOutbound, torOutbound, yggLeaseNeighbors, torLeaseNeighbors, yggOutboundNeighbors,
        torOutboundNeighbors, firstMarker, secondMarker, registrationCount, ended, afterCut } = window.echoProbe;
      return { mode, stage, paths, lanes, yggLinks, torLinks, yggLeases, torLeases,
        yggOutbound, torOutbound, yggLeaseNeighbors, torLeaseNeighbors, yggOutboundNeighbors,
        torOutboundNeighbors, firstMarker, secondMarker, registrationCount, ended, afterCut };
    }).catch(() => null);
    if (state) console.error('Echo test state', JSON.stringify(state));
    throw error;
  } finally {
    await browser.close();
  }
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
