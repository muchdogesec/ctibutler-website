// Generated from agent-guidance/scripts/integrations. Run after jekyll build.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { chromium } = require('playwright-core');

(async () => {
  const origin = 'https://' + fs.readFileSync('CNAME', 'utf8').trim();
  const browser = await chromium.launch({channel: 'chrome'});
  try {
    for (const width of [320, 768, 1280, 375]) {
      const enabled = width !== 375;
      const page = await browser.newPage({viewport: {width, height: 800}, javaScriptEnabled: enabled});
      page.setDefaultTimeout(5000);
      await page.route('**/*', route => {
        const url = new URL(route.request().url());
        if (url.origin !== origin) return route.abort();
        if (process.argv.includes('--live')) return route.continue();
        const path = '_site' + url.pathname.replace(/\/$/, '/index.html');
        return fs.existsSync(path) ? route.fulfill({path}) : route.abort();
      });
      await page.addInitScript(() => Object.defineProperty(navigator, 'clipboard', {
        value: {writeText: async text => { window.copied = text; }}
      }));
      const response = await page.goto(origin + '/ai-agents/');
      assert(response.ok());
      const panel = page.locator('.mcp-example:visible');
      assert.equal(await panel.count(), enabled ? 1 : 5);
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      const choices = page.locator('.mcp-choices button');
      assert.equal(new Set(await choices.allInnerTexts()).size, enabled ? 5 : 0);
      const prompts = new Set();
      for (const choice of await choices.all()) {
        await choice.click();
        assert.equal(await choice.getAttribute('aria-pressed'), 'true');
        assert.equal(await page.locator('.mcp-choices [aria-pressed=true]').count(), 1);
        assert.equal(await panel.getAttribute('id'), await choice.getAttribute('aria-controls'));
        assert(await panel.locator('small').innerText());
        const prompt = await panel.locator('p').innerText();
        assert(prompt);
        prompts.add(prompt);
        await panel.getByRole('button', {name: 'Copy prompt'}).click();
        assert.equal(await page.evaluate(() => window.copied), prompt);
        assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      }
      if (enabled) assert.equal(prompts.size, 5);
      await page.close();
    }
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
