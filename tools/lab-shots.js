// Screenshots of the lab controller's view of the simulated switch (docs/testing.md).
// Environment: LAB_URL (https://host:8443), U and P (admin login), AGENT_IP (the simulated switch's address as
// the controller lists it), CHROMIUM (browser path, optional). Needs the playwright package on NODE_PATH:
//   node tools/lab-shots.js <outdir> <label>
// Saves <label>-devices.png, -panel.png, -strip.png (the panel's port strip) and -portmanager.png at scale 2.
const { chromium } = require('playwright');
const [outdir, label] = process.argv.slice(2);
const BASE = process.env.LAB_URL.replace(/\/$/, '');

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM || '/usr/bin/chromium' });
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1600, height: 1000 }, deviceScaleFactor: 2 });
  const page = await ctx.newPage();
  await page.goto(`${BASE}/manage/account/login`, { waitUntil: 'networkidle' });
  await page.fill('input[name="username"]', process.env.U);
  await page.fill('input[name="password"]', process.env.P);
  await page.keyboard.press('Enter');
  await page.waitForURL(/\/manage\/default\//, { timeout: 60000 });
  await page.goto(`${BASE}/manage/default/devices`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(3000);
  const later = page.getByText('Remind Me Later');
  if (await later.count()) await later.first().click();
  await page.waitForTimeout(1000);
  await page.screenshot({ path: `${outdir}/${label}-devices.png` });
  // Open the switch's side panel from its row, then its port view.
  await page.locator('tr', { hasText: process.env.AGENT_IP }).first().click();
  await page.waitForTimeout(4000);
  await page.screenshot({ path: `${outdir}/${label}-panel.png` });
  // The port strip and legend at the top of the panel, enlarged.
  await page.screenshot({ path: `${outdir}/${label}-strip.png`, clip: { x: 1216, y: 160, width: 368, height: 170 } });
  const pm = page.getByRole('button', { name: 'Port Manager' });
  if (await pm.count()) {
    await pm.first().click();
    await page.waitForTimeout(5000);
    await page.screenshot({ path: `${outdir}/${label}-portmanager.png` });
  }
  await browser.close();
})().catch((e) => { console.error(String(e).slice(0, 300)); process.exit(1); });
