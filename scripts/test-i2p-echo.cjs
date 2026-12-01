// Open a provisioned card in a fresh Chromium profile and dial the PBX echo service.
const { chromium } = require('playwright-core');
const assert = require('node:assert/strict');

async function main() {
  const [url, cardFile, option] = process.argv.slice(2);
  assert.ok(url && cardFile && (!option || option === '--ygg'), 'Usage: node scripts/test-i2p-echo.cjs <site-url> <card-file> [--ygg]');
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_BIN || '/usr/bin/google-chrome',
    args: ['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream'],
  });
  try {
    const page = await browser.newPage({ permissions: ['microphone'], serviceWorkers: 'block' });
    await page.addInitScript(() => {
      window.echoProbe = { mode: '', receivedFrames: 0, lanes: 0, stage: '', ygg: false, ntcp2: false };
      const RealWorker = window.Worker;
      window.Worker = class extends RealWorker {
        constructor(...args) {
          super(...args);
          this.addEventListener('message', ({ data }) => {
            if (data.type === 'playback') window.echoProbe.receivedFrames += data.frames.length;
            if (data.type === 'telemetry') window.echoProbe.lanes = data.activeLanes;
            if (data.type === 'transport') {
              const stage = data.boot?.stage;
              if (data.boot?.state === 'done' && (stage === 'ygg' || stage === 'ntcp2')) {
                window.echoProbe[stage] = true;
              }
              Object.assign(window.echoProbe, { mode: data.mode,
                stage: ['ygg', 'ntcp2', 'router', 'session', 'inbound', 'outbound', 'tunnels'].includes(stage) ? stage : '' });
            }
          });
        }
      };
    });
    await page.goto(url);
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
    if (option === '--ygg') {
      const probe = await page.evaluate(() => window.echoProbe);
      assert.ok(probe.ygg && probe.ntcp2, 'A Yggdrasil peering and an authenticated NTCP2 session are required');
    }
    await page.locator('#tab-audio').click();
    await page.locator('#echo-test-button').click();
    await page.getByRole('button', { name: 'Use masked voice' }).click();
    await page.waitForFunction(() => window.echoProbe.receivedFrames > 0 &&
      document.querySelector('#call-status').textContent.startsWith('In Call'), undefined, { timeout: 60000 });
    const result = await page.evaluate(() => window.echoProbe);
    assert.equal(result.mode, 'live');
    assert.equal(result.lanes, 16);
    await page.locator('#hangup-button').click();
    await page.waitForFunction(() => document.querySelector('#call-status').textContent === 'Ready');
    console.log('9196 answered over 16 live I2P streams;', result.receivedFrames, 'audio frames played; call released.');
  } finally {
    await browser.close();
  }
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
