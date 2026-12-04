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
    const phoneFixtures = () => {
      window.testCardReveals = 0;
      document.addEventListener('animationstart', event => {
        if (event.animationName === 'card-reveal') window.testCardReveals++;
      });
      Object.defineProperty(navigator, 'contacts', { value: { select: async () => [{ tel: ['+1 202 555 0101', '+1 202 555 0102'] }] } });
      window.Worker = class extends EventTarget {
        postMessage(msg) {
          window.testPhoneWorker = this;
          if (msg.type === 'prepare-router') {
            window.preparedPhone = this;
            queueMicrotask(() => this.dispatchEvent(new MessageEvent('message', {
              data: { type: 'transport', mode: 'router-ready' },
            })));
          }
          if (msg.type === 'invite') window.testInvites = (window.testInvites || 0) + 1;
          if (msg.type === 'bye') {
            window.testLastBye = msg.callId;
            if (!window.testHoldBye) queueMicrotask(() => this.dispatchEvent(new MessageEvent('message',
              { data: { type: 'call-ended', callId: msg.callId, reason: 'hangup' } })));
          }
          if (msg.type === 'connect') queueMicrotask(() => this.dispatchEvent(new MessageEvent('message',
            { data: { type: 'transport', mode: 'live', label: 'Live' } })));
        }
        terminate() {}
      };
    };
    const url = `http://127.0.0.1:${server.address().port}/`;
    const moduleResponse = body => ({ contentType: 'application/javascript', body });
    await page.addInitScript(phoneFixtures);
    // Exercise old T1 invitations in their supported legacy deployment.
    await page.route('**/public-bootstrap.js', route => route.fulfill(moduleResponse('export const publicBootstrap = null;')));
    await page.goto(url);
    assert.equal(await page.locator('#install-app, #install-guide, link[rel="manifest"]').count(), 0);
    for (const [width, height] of [[320, 568], [933, 410], [1400, 615], [3840, 2160]]) {
      await page.setViewportSize({ width, height });
      const layout = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        scrollHeight: document.documentElement.scrollHeight,
        items: ['.site-header h1', '.file-action', '#paste-card', '#card-code', '.onboarding .launch-log'].map(selector => {
          const node = document.querySelector(selector), box = node.getBoundingClientRect();
          return { selector, visible: getComputedStyle(node).display !== 'none', top: box.top, bottom: box.bottom };
        }),
      }));
      assert.ok(layout.scrollWidth <= width && layout.scrollHeight <= height &&
        layout.items.every(item => item.visible && item.top >= 0 && item.bottom <= height), JSON.stringify({ width, height, layout }));
    }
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
    const palette = selector => page.locator(selector).evaluate(node => {
      const style = getComputedStyle(node);
      return [style.colorScheme, style.backgroundColor, style.color];
    });
    const cardColors = await palette('#onboarding');
    assert.deepEqual(cardColors, ['dark', 'rgb(21, 21, 21)', 'rgb(244, 244, 244)']);
    assert.equal((await palette('.file-action'))[1], 'rgb(235, 120, 31)');
    const theme = page.getByRole('switch', { name: 'Day theme' });
    await theme.focus();
    await page.keyboard.press('Space');
    assert.equal(await theme.getAttribute('aria-checked'), 'true');
    const dayColors = await palette('#onboarding');
    assert.equal(dayColors[0], 'light');
    assert.notEqual(dayColors[1], cardColors[1]);
    await page.reload();
    await page.waitForFunction(() => document.querySelector('#theme-toggle').getAttribute('aria-checked') === 'true');
    assert.deepEqual(await palette('#onboarding'), dayColors);
    await theme.click();
    const field = page.locator('#card-code');
    const entry = page.locator('#card-entry');
    await field.fill('I2CARD2-invalid');
    await page.locator('#onboarding-status[data-tone="error"]').waitFor();
    assert.ok(await page.locator('#onboarding').isVisible());
    assert.equal(await page.evaluate(() => window.testCardReveals), 0);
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
      await page.emulateMedia({ reducedMotion: text === demo ? 'no-preference' : 'reduce' });
      await field.focus();
      await page.keyboard.insertText(text);
      await page.locator('#console').waitFor();
      assert.equal(await page.evaluate(() => document.activeElement.id), 'console-title');
      if (text === demo) {
        await entry.waitFor();
        assert.equal(await entry.evaluate(el => getComputedStyle(el).pointerEvents), 'none');
        assert.equal(await page.locator('#call-status').innerText(), 'Ready', 'worker connects during the reveal');
        await page.evaluate(() => window.finishFileRead('invalid stale card'));
        assert.equal(await page.locator('#onboarding-status').textContent(), '');
        await entry.waitFor({ state: 'hidden' });
      } else {
        assert.ok(await entry.isHidden(), 'reduced motion opens directly');
      }
      assert.match(await page.locator('#operator-extension').innerText(), /1001/);
      await page.locator('#lock-profile-button').click();
      await field.waitFor();
    }
    await page.emulateMedia({ reducedMotion: 'no-preference' });
    await page.evaluate(code => {
      const data = new DataTransfer();
      data.items.add(new File([code], 'usercard.txt'));
      document.querySelector('#card-drop-zone').dispatchEvent(new DragEvent('drop', { dataTransfer: data }));
    }, demo);
    await entry.waitFor();
    await page.locator('#lock-profile-button').click();
    await field.waitFor();
    assert.ok(await entry.isHidden(), 'Change card dismisses a running transition');

    await page.evaluate(code => {
      const clipboardData = new DataTransfer();
      clipboardData.items.add(new File([code], 'usercard.txt', { type: 'text/plain' }));
      document.querySelector('#card-code').dispatchEvent(new ClipboardEvent('paste', { clipboardData, bubbles: true, cancelable: true }));
    }, demo);
    await page.locator('#console').waitFor();
    assert.match(await page.locator('#operator-extension').innerText(), /1001/);
    await page.locator('#lock-profile-button').click();
    await field.waitFor();

    const secret = Buffer.alloc(16, 1);
    let invitationRequests = 0;
    await page.route('https://trial.invalid/trial/*', route => { invitationRequests++; return route.abort(); });
    await field.fill('T1-trial.invalid:' + secret.toString('base64url'));
    await page.getByText('Use the full I2CARD2 code from your trial card.').waitFor();
    assert.equal(invitationRequests, 0);
    await page.locator('#card-file').setInputFiles(sample('usercard-1002.txt'));
    await entry.waitFor();
    await page.locator('#console').waitFor();
    assert.match(await page.locator('#operator-extension').innerText(), /1002/);
    assert.deepEqual(await palette('#softphone-shell'), cardColors);
    await theme.click();
    assert.deepEqual(await palette('#softphone-shell'), dayColors);
    await theme.click();
    await page.waitForFunction(() => document.querySelector('#call-status').textContent === 'Ready');
    assert.equal(await page.locator('#install-app, #install-guide').count(), 0);
    for (const [width, height] of [[867, 380], [1280, 570], [1400, 615], [3840, 2160]]) {
      await page.setViewportSize({ width, height });
      const layout = await page.evaluate(() => ({
        width: document.documentElement.scrollWidth, height: document.documentElement.scrollHeight,
        phoneBottom: document.querySelector('#softphone-shell').getBoundingClientRect().bottom,
      }));
      assert.ok(layout.width <= width && layout.height <= height && layout.phoneBottom <= height, JSON.stringify({ width, height, layout }));
    }
    const progress = page.locator('#network-progress');
    assert.equal(await progress.getAttribute('aria-valuenow'), '100');
    assert.ok(await progress.isHidden());
    const smsNotice = page.getByText('UNDER CONSTRUCTION', { exact: true });
    assert.ok(await smsNotice.isHidden());
    await page.locator('#tab-sms').click();
    assert.ok(await smsNotice.isVisible());
    await page.evaluate(() => window.testPhoneWorker.dispatchEvent(new MessageEvent('message', {
      data: { type: 'sms-result', accepted: true },
    })));
    assert.equal(await page.locator('#sms-status').innerText(), 'Request accepted. Delivery unconfirmed.');
    await page.locator('#tab-dialpad').click();
    assert.ok(await smsNotice.isHidden());
    const shell = page.locator('#softphone-shell');
    const drawer = shell.locator('.tech-details');
    await drawer.locator('summary').click();
    await page.waitForFunction(() => document.querySelector('.tech-details summary').textContent === 'Back to phone');
    assert.ok(await drawer.locator('summary').isVisible());
    assert.ok(await page.locator('#details-identity').isVisible());
    await page.locator('#details-next').click();
    assert.ok(await page.locator('#details-server').isVisible());
    const seenLanes = [];
    for (let pageNumber = 0; pageNumber < 4; pageNumber++) {
      await page.locator('#details-next').click();
      seenLanes.push(...await page.locator('#lane-matrix .lane:visible').evaluateAll(items => items.map(item => item.id)));
    }
    assert.deepEqual(seenLanes, Array.from({ length: 16 }, (_, i) => `lane-${i}`));
    assert.ok(await page.locator('#details-next').isDisabled());
    await page.locator('#details-prev').click();
    assert.match(await page.locator('#details-page').innerText(), /Lanes 8–11/);
    await page.evaluate(() => {
      const hangup = document.querySelector('#hangup-button');
      hangup.disabled = false;
      hangup.addEventListener('click', () => { window.testDetailsHangup = true; }, { once: true });
    });
    await page.locator('#details-hangup').click();
    assert.equal(await page.evaluate(() => window.testDetailsHangup), true);
    await drawer.locator('summary').click();
    assert.ok(await page.locator('#tab-dialpad').isVisible());
    await page.setViewportSize({ width: 320, height: 568 });
    const longStatus = 'Connection failed. Check your network settings and try again. The remote I2P connection is unavailable.';
    await page.evaluate(async text => {
      const view = await import('./handset-view.js');
      view.state.callId = 'layout-test';
      view.ui.callStrip.hidden = false;
      view.setStatusDetail(text);
      view.syncCallControls();
    }, longStatus);
    assert.ok(await page.locator('#hangup-button').isVisible());
    assert.ok(await page.locator('#hangup-button').isEnabled());
    assert.ok(await page.evaluate(() => document.documentElement.scrollHeight <= innerHeight));
    await page.getByRole('button', { name: 'Show full status' }).focus();
    await page.keyboard.press('Enter');
    assert.equal(await page.locator('#status-dialog-text').innerText(), longStatus);
    await page.keyboard.press('Escape');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'status-more');
    await page.locator('.caller-settings summary').click();
    assert.ok(await page.locator('#caller-hangup').isVisible());
    await page.locator('#add-caller').click();
    assert.ok(await page.locator('#new-caller').isVisible());
    assert.ok(await page.evaluate(() => document.documentElement.scrollHeight <= innerHeight));
    await page.evaluate(() => {
      document.querySelector('#hangup-button').addEventListener('click', event => {
        window.testCallerHangup = true;
        event.stopImmediatePropagation();
      }, { capture: true, once: true });
    });
    await page.locator('#caller-hangup').click();
    assert.equal(await page.evaluate(() => window.testCallerHangup), true);
    await page.locator('#add-caller').click();
    await page.locator('.caller-settings summary').click();
    assert.ok(await page.locator('#hangup-button').isVisible());
    await page.evaluate(async () => {
      const view = await import('./handset-view.js');
      view.state.callId = null;
      view.ui.callStrip.hidden = true;
      view.setStatusDetail('');
      view.syncCallControls();
    });
    assert.ok(await page.locator('.caller-settings').evaluate(el => el.open));
    const panel = page.getByRole('region', { name: 'Softphone', exact: true });
    const transport = mode => page.evaluate(mode => window.testPhoneWorker.dispatchEvent(new MessageEvent('message', {
      data: { type: 'transport', mode, label: 'test' },
    })), mode);
    await transport('connecting');
    assert.ok(await progress.isVisible());
    assert.equal(await panel.evaluate(el => getComputedStyle(el).filter), 'grayscale(1)');
    assert.equal(await progress.evaluate(el => getComputedStyle(el).filter), 'none');
    await transport('live');
    assert.equal(await panel.evaluate(el => getComputedStyle(el).filter), 'none');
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
    assert.ok(await page.locator('#verified-caller-id').isVisible());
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
    await page.evaluate(() => { window.testHoldBye = true; });
    await page.locator('#hangup-button').click();
    assert.equal(await page.locator('#call-status').textContent(), 'Ending call…');
    assert.ok(await page.locator('#call-button').isDisabled());
    await page.evaluate(() => {
      const deliver = data => window.testPhoneWorker.dispatchEvent(new MessageEvent('message', { data }));
      deliver({ type: 'call-ended', callId: 'an-older-call', reason: 'hangup' });
      deliver({ type: 'connected', transport: 'live' });
      deliver({ type: 'transport', mode: 'live', label: 'Live' });
    });
    assert.equal(await page.locator('#call-status').textContent(), 'Ending call…');
    await page.evaluate(() => window.testPhoneWorker.dispatchEvent(new MessageEvent('message', {
      data: { type: 'call-ended', callId: window.testLastBye, reason: 'hangup' },
    })));
    assert.equal(await page.locator('#call-status').textContent(), 'Ready');
    assert.ok(await page.locator('#call-button').isEnabled());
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
    assert.ok(await entry.isHidden());
    assert.equal(await page.evaluate(() => window.testCardReveals), 0, 'restoring a saved card skips the reveal');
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
      data: { type: 'transport', mode: 'loopback', label: 'Offline preview', reason: 'Offline preview card' },
    })));
    assert.match(await page.locator('#status-detail').innerText(), /Change card/);
    assert.ok(await page.locator('#reconnect-button').isHidden());
    await page.evaluate(() => window.testPhoneWorker.dispatchEvent(new MessageEvent('message', {
      data: { type: 'transport', mode: 'expired', label: 'Trial finished' },
    })));
    assert.equal(await page.locator('#call-status').textContent(), 'Trial finished');
    assert.match(await page.locator('#status-detail').textContent(), /three trial calls/);
    for (const id of ['call-button', 'echo-test-button', 'tone-test-button']) {
      assert.ok(await page.locator('#' + id).isDisabled(), id);
    }
    assert.ok(await page.locator('#reconnect-button').isHidden());
    const publicPage = await browser.newPage({ viewport: { width: 320, height: 640 }, serviceWorkers: 'block' });
    await publicPage.addInitScript(phoneFixtures);
    const actual = await readFile(path.join(__dirname, '../ui/dist/public-bootstrap.js'), 'utf8');
    const fakeConfig = { forwarder_url: 'wss://bridge.example/stream', snapshot_url: 'https://snapshot.example/netdb',
      snapshot_sha256: 'ab'.repeat(32), capability: Buffer.alloc(32, 7).toString('base64url') };
    // A configured production build exercises its own config with the mock worker.
    // For the unconfigured build supply an offline fixture with the same module surface.
    if (actual.includes('publicBootstrap = null;')) {
      await publicPage.route('**/public-bootstrap.js', route =>
        route.fulfill(moduleResponse('export const publicBootstrap = ' + JSON.stringify(fakeConfig))));
    }
    const external = [];
    await publicPage.route(/^https?:\/\/(?!127\.0\.0\.1:)/, route => {
      external.push(route.request().url());
      return route.abort();
    });
    await publicPage.goto(url);
    const bootstrapBar = publicPage.getByRole('progressbar', { name: 'I2P router startup' });
    await publicPage.waitForFunction(() => document.querySelector('#bootstrap-progress').getAttribute('aria-valuenow') === '100');
    assert.match(await bootstrapBar.innerText(), /I2P tunnels ready/);
    assert.ok(await publicPage.evaluate(() => document.documentElement.scrollHeight <= innerHeight));
    // A configured bootstrap and its diagnostic notice can coexist. Exercise
    // wider fallback font metrics, not only the fonts on the developer's host.
    await publicPage.setViewportSize({ width: 320, height: 568 });
    await publicPage.evaluate(() => {
      const notice = document.querySelector('#network-requirements');
      notice.hidden = false;
      notice.textContent = 'I2P bootstrap is not configured. Direct Sockets is unavailable in this browser tab.';
    });
    for (const font of ['Arial, sans-serif', '"DejaVu Sans", sans-serif', '"Liberation Sans", sans-serif']) {
      const fontStyle = await publicPage.addStyleTag({ content: `body, body * { font-family: ${font} !important; }` });
      const layout = await publicPage.evaluate(() => {
        const card = document.querySelector('#onboarding').getBoundingClientRect();
        const selectors = ['.site-header h1', '#network-requirements', '#bootstrap-progress', '#card-file', '#paste-card', '#card-code', '.onboarding .launch-log'];
        const visible = selectors.every(selector => {
          const node = document.querySelector(selector), box = node.getBoundingClientRect();
          return getComputedStyle(node).display !== 'none' && box.top >= 0 && box.bottom <= innerHeight;
        });
        return { height: document.documentElement.scrollHeight, cardBottom: card.bottom, visible };
      });
      assert.ok(layout.height <= 568 && layout.cardBottom <= 568 && layout.visible, JSON.stringify({ font, layout }));
      await fontStyle.evaluate(node => node.remove());
    }
    await publicPage.evaluate(() => { document.querySelector('#network-requirements').hidden = true; });
    await publicPage.setViewportSize({ width: 320, height: 640 });
    await publicPage.locator('#card-code').fill('T1-trial.invalid:' + secret.toString('base64url'));
    await publicPage.getByText('Use the full I2CARD2 code from your trial card.').waitFor();
    await publicPage.locator('#card-file').setInputFiles(path.join(__dirname, '../ui/tests/public-demo-card.txt'));
    await publicPage.locator('#console').waitFor();
    assert.ok(await publicPage.evaluate(() => window.testPhoneWorker === window.preparedPhone));
    assert.deepEqual(external, []);
    await publicPage.route('**/public-bootstrap.js', route => route.fulfill(moduleResponse(
      'export const publicBootstrap = ' + JSON.stringify({ ...fakeConfig, transport: 'ygg' }))));
    await publicPage.reload();
    await publicPage.waitForFunction(() => !!window.preparedPhone);
    const peerEvent = data => publicPage.evaluate(data => window.preparedPhone.dispatchEvent(
      new MessageEvent('message', { data })), data);
    await peerEvent({ type: 'transport', mode: 'connecting', boot: { stage: 'ygg', state: 'active' } });
    await publicPage.getByText('0 direct peers · Searching', { exact: true }).waitFor();
    await peerEvent({ type: 'peer-count', count: 2 });
    await publicPage.getByText('2 direct peers connected', { exact: true }).waitFor();
    await peerEvent({ type: 'peer-count', count: 2, i2pLinks: 5 });
    await publicPage.getByText('2 Yggdrasil peers · 5 I2P links', { exact: true }).waitFor();
    await peerEvent({ type: 'peer-count', count: 1 });
    await publicPage.getByText('1 direct peer connected', { exact: true }).waitFor();
    await peerEvent({ type: 'peer-count', count: 0, i2pLinks: 5 });
    await publicPage.getByText('0 direct peers · Reconnecting', { exact: true }).waitFor();
    await peerEvent({ type: 'transport', mode: 'offline' });
    await peerEvent({ type: 'peer-count', count: 0 });
    await publicPage.getByText('0 direct peers connected', { exact: true }).waitFor();
    await peerEvent({ type: 'transport', mode: 'connecting', boot: { stage: 'tor', state: 'active' } });
    await publicPage.getByText('Tor · Finding I2P links', { exact: true }).waitFor();
    await peerEvent({ type: 'peer-count', transport: 'tor', count: 3 });
    await publicPage.getByText('Tor · 3 I2P links', { exact: true }).waitFor();
    await peerEvent({ type: 'transport', mode: 'offline' });
    await publicPage.getByText('Tor · 0 I2P links', { exact: true }).waitFor();
    await publicPage.locator('#card-file').setInputFiles(path.join(__dirname, '../ui/tests/public-demo-card.txt'));
    await publicPage.locator('#console #peer-link').waitFor();
    await peerEvent({ type: 'peer-count', transport: 'tor', count: 4 });
    await publicPage.locator('#console').getByText('Tor · 4 I2P links', { exact: true }).waitFor();
    await publicPage.close();
    console.log('Handset layout, contacts, mute and encrypted caller ID restore passed.');
  } finally { server.close(); await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
