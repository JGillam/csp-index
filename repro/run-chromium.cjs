// Load every case page in Chromium; the server log records what happened.
const { chromium } = require('playwright');
(async () => {
  const cases = process.argv.slice(2);
  const browser = await chromium.launch();
  console.error('chromium', browser.version());
  for (const c of cases) {
    const page = await browser.newPage();
    console.log(`=== ${c}`);
    await page.goto(`http://localhost:8000/page/${c}`);
    await page.waitForTimeout(1500);
    await page.close();
  }
  await browser.close();
})();
