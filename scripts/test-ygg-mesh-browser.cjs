// Invoked only by test-ygg-mesh.py against its local fixture and production WASM.
const { chromium } = require('playwright-core');
const fs = require('node:fs');
const [url, spki, peer, sha, mesh, directory] = process.argv.slice(2);
(async () => {
  const browser = await chromium.launch({args:[`--ignore-certificate-errors-spki-list=${spki}`], ...(process.env.CHROMIUM_PATH ? {executablePath:process.env.CHROMIUM_PATH} : {})});
  try {
    const page = await browser.newPage({serviceWorkers:'block'});
    await page.goto(url);
    await page.evaluate(options => {
      window.events = [];
      window.fixtureWorker = new Worker('/client.js', {type:'module'});
      window.fixtureWorker.onmessage = ({data}) => window.events.push(data);
      window.fixtureWorker.onerror = event => window.events.push({error:event.message});
      window.fixtureWorker.postMessage(options);
    }, {peer, sha, mesh});
    let printed = 0;
    for (let n = 0; n < 180; n++) {
      const events = await page.evaluate(() => window.events);
      for (const event of events.slice(printed)) console.log(JSON.stringify(event));
      printed = events.length;
      if (events.some(event => event.error)) throw Error('router failed');
      const native = fs.existsSync(`${directory}/ntcp2.log`) ? fs.readFileSync(`${directory}/ntcp2.log`, 'utf8') : '';
      const endpoint = events.find(event => event.bound)?.bound;
      const incomingIp = endpoint?.slice(0, endpoint.indexOf(']') + 1);
      const tunnelReady = events.some(event => event.stage === 'tunnels' && event.state === 'done');
      const ntcpReady = events.some(event => event.stage === 'ntcp2' && event.state === 'done');
      if (incomingIp && native.includes(`Connected from ${incomingIp}`) && native.includes('SessionConfirmed received') && native.includes(`SessionConfirmed from ${incomingIp}`) && native.includes('Received message decrypted') && native.includes('NTCP2: I2NP') && !native.includes('Address not found in SessionConfirmed') && tunnelReady && ntcpReady) {
        await page.evaluate(() => window.fixtureWorker.postMessage({op:'stop'}));
        await page.waitForFunction(() => window.events.some(event => event.stopped), undefined, {timeout:10000});
        console.log(JSON.stringify({nativeSourceVerified:true, nativeSessionConfirmed:true, nativeI2np:true, ntcpReady:true, tunnelsReady:true, stopped:true}));
        return;
      }
      await page.waitForTimeout(500);
    }
    throw Error('native mesh test timed out');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode=1; });
