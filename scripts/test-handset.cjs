// Exercise the built phone in Chromium. The carrier and device contacts are fixtures.
const { chromium } = require('playwright-core');
const assert = require('node:assert/strict');
const path = require('node:path');
const { readFile } = require('node:fs/promises');
const { createServer } = require('node:http');

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROME_BIN || '/usr/bin/google-chrome',
    args: ['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream'] });
  // Worklet module fetches run outside Playwright's page request interception.
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    const pathname = url.pathname === '/' ? '/index.html' : url.pathname;
    try {
      const data = await readFile(path.join(__dirname, '../ui/dist', pathname));
      const type = { '.html': 'text/html', '.js': 'application/javascript', '.css': 'text/css',
        '.wasm': 'application/wasm' }[path.extname(pathname)];
      res.writeHead(200, { 'Content-Type': type || 'application/octet-stream' }).end(data);
    } catch { res.writeHead(404).end(); }
  });
  try {
    await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
    const page = await browser.newPage({ viewport: { width: 320, height: 820 }, serviceWorkers: 'block', permissions: ['microphone'] });
    await page.addInitScript(() => {
      Object.defineProperty(navigator, 'contacts', { value: { select: async () => [{ tel: ['+1 202 555 0101', '+1 202 555 0102'] }] } });
      window.Worker = class extends EventTarget {
        postMessage(msg) {
          window.testPhoneWorker = this;
          if (msg.type === 'invite') window.testInvites = (window.testInvites || 0) + 1;
          if (msg.type === 'connect') queueMicrotask(() => this.dispatchEvent(new MessageEvent('message',
            { data: { type: 'transport', mode: 'live', label: 'Live' } })));
        }
        terminate() {}
      };
    });
    await page.goto(`http://127.0.0.1:${server.address().port}/`);
    await page.evaluate(() => {
      const offer = new Event('beforeinstallprompt', { cancelable: true });
      window.installRequests = 0;
      offer.prompt = () => { window.installRequests++; return Promise.resolve({ outcome: 'dismissed' }); };
      window.dispatchEvent(offer);
    });
    const installButton = page.getByRole('button', { name: 'Install', exact: true });
    await installButton.waitFor();
    for (const width of [320, 360, 390]) {
      await page.setViewportSize({ width, height: 640 });
      const layout = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        scrollHeight: document.documentElement.scrollHeight,
        actionBottom: document.querySelector('#card-code').getBoundingClientRect().bottom,
      }));
      assert.ok(layout.scrollWidth <= width && layout.scrollHeight <= 640 && layout.actionBottom <= 640,
        JSON.stringify({ width, layout }));
    }
    await page.setViewportSize({ width: 320, height: 640 });
    await installButton.click();
    assert.equal(await page.evaluate(() => window.installRequests), 1);
    assert.ok(await installButton.isHidden());
    const field = page.locator('#card-code');
    await field.fill('I2CARD2-invalid');
    await page.locator('#onboarding-status[data-tone="error"]').waitFor();
    assert.ok(await page.locator('#onboarding').isVisible());
    await field.fill('');
    const sample = name => path.join(__dirname, '../server/sample-cards/demo', name);
    const demo = (await readFile(sample('usercard-1001.txt'), 'utf8')).trim();
    const oldFormat = `format = I2PHONE-CARD-V2\ncard_id = card-1001\ncard_code = ${demo}\n`;
    // Supersede a slow file read with a pasted card before the read completes.
    await page.evaluate(() => {
      const data = new DataTransfer();
      const file = new File([''], 'slow.txt');
      file.text = () => new Promise(resolve => { window.finishFileRead = resolve; });
      data.items.add(file);
      document.querySelector('#card-drop-zone').dispatchEvent(new DragEvent('drop', { dataTransfer: data }));
    });
    assert.equal(await page.locator('#onboarding-status').innerText(), 'Reading card file…');
    assert.ok(await page.locator('#card-code-help').isHidden());
    assert.ok(await page.evaluate(() => document.documentElement.scrollHeight <= innerHeight));
    for (const text of [demo, oldFormat]) {
      await field.focus();
      await page.keyboard.insertText(text);
      await page.locator('#console').waitFor();
      if (text === demo) {
        await page.evaluate(() => window.finishFileRead('invalid stale card'));
        assert.equal(await page.locator('#onboarding-status').textContent(), '');
      }
      assert.match(await page.locator('#operator-extension').innerText(), /1001/);
      await page.locator('#lock-profile-button').click();
      await field.waitFor();
    }
    await page.locator('#card-file').setInputFiles(sample('usercard-1002.txt'));
    await page.locator('#console').waitFor();
    assert.match(await page.locator('#operator-extension').innerText(), /1002/);
    await page.waitForFunction(() => document.querySelector('#call-status').textContent === 'Ready');
    const privacyNote = page.locator('.security-note');
    assert.ok(await privacyNote.isVisible());
    assert.match(await privacyNote.innerText(), /100% local browser client/);
    const progress = page.getByRole('progressbar', { name: 'I2P connection' });
    assert.equal(await progress.getAttribute('aria-valuenow'), '100');
    assert.match(await progress.innerText(), /Connected via I2P/);
    for (const [width, height] of [[320, 640], [360, 720], [390, 844]]) {
      await page.setViewportSize({ width, height });
      const readyHeight = await page.evaluate(() => document.documentElement.scrollHeight);
      assert.ok(readyHeight <= height, `Ready handset is ${readyHeight}px tall at ${width}x${height}`);
    }
    for (const width of [320, 390, 768]) {
      await page.setViewportSize({ width, height: 820 });
      const layout = await page.evaluate(() => {
        const bounds = sel => document.querySelector(sel).getBoundingClientRect();
        return { height: bounds('.console-heading').height, right: bounds('#lock-profile-button').right,
          buttons: ['#call-button', '#hangup-button', '#mute-button'].map(sel => bounds(sel).top) };
      });
      assert.ok(layout.height <= 48 && layout.right <= width, JSON.stringify({ width, layout }));
      assert.equal(new Set(layout.buttons).size, 1);
    }
    await page.getByRole('button', { name: 'Mute', exact: true }).click();
    assert.equal(await page.locator('#mute-button').getAttribute('aria-pressed'), 'true');
    assert.equal(await page.locator('#mute-button svg').count(), 1);
    await page.locator('#pick-contact').click();
    await page.locator('#contact-numbers').selectOption('+12025550102');
    assert.equal(await page.locator('#target-number').inputValue(), '+1 (202) 555 0102');
    await page.locator('.caller-settings summary').click();
    await page.locator('#add-caller').click();
    await page.locator('#new-caller').fill('+1 (202) 555-0199');
    await page.locator('#new-caller-form button').click();
    await page.waitForFunction(() => document.querySelector('#status-detail').textContent.includes('saved on this device'));
    await page.reload();
    await page.locator('#console').waitFor();
    assert.equal(await page.locator('#verified-caller-id').inputValue(), '+12025550199');
    assert.ok(await page.locator('#verified-caller-id option').count() >= 2);
    await page.locator('#target-number').fill('9196');
    const dialog = page.getByRole('dialog', { name: 'Mask your voice?' });
    await page.locator('#call-button').click();
    await dialog.waitFor();
    assert.equal(await page.evaluate(() => window.testInvites || 0), 0);
    await page.keyboard.press('Escape');
    await dialog.waitFor({ state: 'hidden' });
    await page.locator('#call-button').click();
    await dialog.getByRole('checkbox').check();
    await page.evaluate(() => {
      const devices = navigator.mediaDevices;
      const getStream = devices.getUserMedia.bind(devices);
      devices.getUserMedia = async constraints => {
        await new Promise(resolve => { window.allowTestMicrophone = resolve; });
        return getStream(constraints);
      };
    });
    await dialog.getByRole('button', { name: 'Use masked voice' }).click();
    await page.waitForFunction(() => typeof window.allowTestMicrophone === 'function');
    assert.equal(await page.locator('#status-detail').innerText(), 'Requesting microphone access…');
    assert.equal(await page.evaluate(() => window.testInvites || 0), 0);
    await page.evaluate(() => window.allowTestMicrophone());
    await page.waitForFunction(() => window.testInvites === 1 || document.querySelector('#status-detail').textContent.startsWith('Call blocked:'));
    assert.equal(await page.evaluate(() => window.testInvites), 1, await page.locator('#status-detail').textContent());
    await page.locator('#hangup-button').click();
    await page.reload();
    await page.locator('#console').waitFor();
    await page.locator('#target-number').fill('9196');
    await page.locator('#call-button').click();
    await page.waitForFunction(() => window.testInvites === 1 || document.querySelector('#status-detail').textContent.startsWith('Call blocked:'));
    assert.equal(await page.evaluate(() => window.testInvites), 1, await page.locator('#status-detail').textContent());
    assert.ok(await dialog.isHidden());
    await page.locator('#hangup-button').click();
    await page.locator('#tab-audio').click();
    await page.locator('#voice-setting').selectOption('ask');
    await page.locator('#echo-test-button').click();
    await dialog.getByRole('checkbox').check();
    await dialog.getByRole('button', { name: 'Use natural voice' }).click();
    await page.waitForFunction(() => window.testInvites === 2);
    await page.locator('#hangup-button').click();
    await page.reload();
    await page.locator('#tab-audio').click();
    assert.equal(await page.locator('#voice-setting').inputValue(), 'natural');
    await page.evaluate(() => {
      const detail = 'private-endpoint.invalid';
      for (const data of [
        { type: 'transport', mode: 'connecting', label: detail, boot: { stage: 'router', detail } },
        { type: 'transport', mode: 'offline', label: detail, reason: detail },
        { type: 'sms-result', accepted: false, detail },
        { type: 'error', reason: detail },
      ]) {
        window.testPhoneWorker.dispatchEvent(new MessageEvent('message', { data }));
        if (document.body.textContent.includes(detail) || document.querySelector('#network-progress').getAttribute('aria-valuetext').includes(detail)) {
          throw new Error('The handset rendered a raw endpoint');
        }
      }
    });
    await page.evaluate(() => window.testPhoneWorker.dispatchEvent(new MessageEvent('message', {
      data: { type: 'transport', mode: 'expired', label: 'Trial finished' },
    })));
    assert.equal(await page.locator('#call-status').textContent(), 'Trial finished');
    assert.match(await page.locator('#status-detail').textContent(), /three trial calls/);
    for (const id of ['call-button', 'echo-test-button', 'tone-test-button']) {
      assert.ok(await page.locator('#' + id).isDisabled(), id);
    }
    assert.ok(await page.locator('#reconnect-button').isHidden());
    console.log('Handset layout, contacts, mute and encrypted caller ID restore passed.');
  } finally { server.close(); await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
