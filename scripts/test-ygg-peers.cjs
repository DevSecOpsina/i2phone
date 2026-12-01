// Test the catalog with the browser's actual Origin, DNS and certificate checks.
const { readFileSync } = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');

async function main() {
  const peers = JSON.parse(readFileSync(path.join(__dirname, '../ui/ygg-peers.json'), 'utf8'));
  const site = process.argv[2] || 'https://devsecopsina.github.io/i2phone/';
  const browser = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {});
  try {
    const page = await browser.newPage();
    await page.goto(site, { waitUntil: 'domcontentloaded' });
    if (new URL(page.url()).origin !== new URL(site).origin) throw Error('Site redirected to another origin');
    page.on('console', entry => {
      if (entry.type() === 'error' && entry.text().includes('WebSocket connection to')) console.error(entry.text());
    });
    const results = await page.evaluate(urls => Promise.all(urls.map(url => new Promise(resolve => {
      const started = performance.now();
      const socket = new WebSocket(url, 'ygg-ws');
      const timer = setTimeout(() => finish('timeout'), 20000);
      function finish(result) {
        clearTimeout(timer);
        socket.onopen = socket.onerror = socket.onclose = null;
        socket.close();
        resolve({ url, result, elapsedMs: Math.round(performance.now() - started) });
      }
      socket.onopen = () => finish(socket.protocol === 'ygg-ws' ? 'upgrade' : 'unexpected-subprotocol');
      socket.onerror = () => finish('error');
      socket.onclose = () => finish('closed');
    }))), peers);
    console.log(JSON.stringify({ origin: new URL(page.url()).origin, results }, null, 2));
    if (!results.some(entry => entry.result === 'upgrade')) process.exitCode = 1;
  } finally {
    await browser.close();
  }
}

main().catch(error => { console.error(error.message); process.exitCode = 1; });
