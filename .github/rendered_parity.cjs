// Exercise built pages in Chrome. Intercept requests so no test can contact third parties.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const root = path.resolve(process.argv[2] || '_site');
const host = fs.readFileSync('CNAME', 'utf8').trim();
const invite = host === 'www.siemrules.com';
const pages = ['/', '/404.html', '/pricing/', '/ai-agents/'];
const explainers = fs.readdirSync(root).filter(name => name.startsWith('what-is-'));
assert.equal(explainers.length, 1, 'Expected one product explainer');
pages.push('/' + explainers[0] + '/');
if (invite) pages.push('/register-interest/');
if (fs.existsSync(path.join(root, 'guides'))) {
  for (const entry of fs.readdirSync(path.join(root, 'guides'), {withFileTypes: true})) {
    if (entry.isDirectory()) pages.push('/guides/' + entry.name + '/');
  }
}

async function check(page, route, width) {
  const one = async selector => assert.equal(await page.locator(selector).count(), 1, selector);
  await page.setViewportSize({ width, height: 900 });
  await page.goto('https://' + host + route);
  await page.evaluate(() => document.fonts.ready);
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'Horizontal overflow');
  await one('h1');
  await one('header .company-name a[href="/"] img');
  await one('header nav.site-nav #nav-list');
  const links = page.locator('#nav-list .nav-link');
  const destinations = await links.evaluateAll(nodes => nodes.map(a => a.href));
  assert.deepEqual(destinations, ['/ai-agents/', '/pricing/', invite ? '/register-interest/' :
    'https://' + host.replace('www.', 'app.')].map(url => new URL(url, page.url()).href));
  const menu = page.locator('header button#open-nav[aria-controls="nav-list"]');
  const mobile = width < 768;
  assert.equal(await menu.isVisible(), mobile, 'Menu button breakpoint');
  if (mobile) {
    assert.equal(await menu.getAttribute('aria-expanded'), 'false');
    assert(await page.locator('#nav-list').isHidden(), 'Mobile menu must start closed');
    await menu.click();
    assert.equal(await menu.getAttribute('aria-expanded'), 'true');
  }
  for (const link of await links.all()) assert(await link.isVisible(), 'Hidden navigation link');
  assert(await page.locator('#nav-list > li').evaluateAll(items =>
    items.every(item => getComputedStyle(item).listStyleType === 'none')), 'Navigation bullet markers');
  if (mobile) {
    await links.first().focus();
    await page.keyboard.press('Escape');
    assert(await page.locator('#nav-list').isHidden(), 'Escape should close the menu');
    assert(await menu.evaluate(el => document.activeElement === el), 'Missing focus return');
  }
  await one('footer .footer-meta .copyright');
  const columns = page.locator('footer .footer-columns > .footer-column');
  assert.deepEqual(await columns.locator('h2').allTextContents(), ['About', 'Resources', 'App']);
  const resources = columns.nth(1).locator('a');
  assert.deepEqual(await resources.evaluateAll(items => items.map(a => a.textContent.trim())),
    ['Blog', 'Demos', 'GitHub', 'Support']);
  const app = columns.last().locator('a');
  const appHost = 'https://' + host.replace('www.', 'app.');
  const collections = {
    'www.obstracts.com': ['/posts', '/feeds'],
    'www.stixify.com': ['/reports', '/dossiers'],
    'www.ctibutler.com': ['/search'],
    'www.vulmatch.com': ['/vulnerabilities', '/cnas'],
  };
  const destinationsInApp = invite ? ['/register-interest/', '/ai-agents/'] :
    [...collections[host], '/', '/'].map(path => appHost + path);
  assert.deepEqual(await app.evaluateAll(items => items.map(a => a.href)),
    destinationsInApp.map(url => new URL(url, page.url()).href), 'App links must use public collection or access pages');
  if (!mobile) {
    const tops = await columns.evaluateAll(items => items.map(column => column.getBoundingClientRect().top));
    assert.equal(new Set(tops).size, 1, 'Desktop footer columns must share a row');
  }
  if (route === '/') {
    const buttons = page.locator('.homepage-hero .homepage-primary, .bottom-cta .homepage-primary');
    assert.equal(await buttons.count(), 2);
    for (const button of await buttons.all()) {
      assert(await button.evaluate(el => {
        const style = getComputedStyle(el);
        const box = el.getBoundingClientRect();
        return box.height >= 44 && box.left >= 0 && box.right <= innerWidth &&
          style.backgroundColor !== 'rgba(0, 0, 0, 0)' && style.backgroundColor !== style.color;
      }), 'Primary actions must stay filled, tappable buttons');
    }
    if (mobile) {
      assert(await page.locator('.homepage-hero-preview img').evaluate(img => {
        const box = img.getBoundingClientRect();
        return img.naturalWidth > 0 && box.width > 0 && box.left >= 0 && box.right <= innerWidth &&
          box.width <= img.closest('figure').clientWidth + 1;
      }), 'Hero image must fit the available space');
      assert(await page.locator('.homepage-demo').isVisible());
    }
    const rows = page.locator('.homepage-hero-grid, .homepage-features > section > .flex');
    const positions = await rows.evaluateAll(items => items.map(row => {
      const copy = row.firstElementChild.getBoundingClientRect();
      const media = row.querySelector('figure').getBoundingClientRect();
      if (media.top >= copy.bottom - 1) return 'below';
      return media.left >= copy.right - 1 ? 'right' : media.right <= copy.left + 1 ? 'left' : 'overlap';
    }));
    assert(positions.length > 1, 'Missing homepage feature rows');
    assert.deepEqual(positions, positions.map((_, i) => width < 768 ? 'below' : i % 2 ? 'left' : 'right'),
      'Homepage media should alternate from the hero on desktop and follow the copy on mobile');
    return;
  }
  if (route === '/ai-agents/') {
    await one('main.agents > h1 + p.lead');
    await one('link[href="/assets/css/agents.css"]');
    await one('.agents > .agent-grid');
    const cards = page.locator('.agent-grid > *');
    assert(await cards.count() > 0, 'Missing integration cards');
    for (const card of await cards.all()) assert.equal(await card.locator('h3 + p + a[href]').count(), 1);
    if (invite) return one('.agents a[href="/register-interest/"]');
    await one('.agent-setup code#instruction + button#copy-agent + [role=status]');
    await one('.agent-setup aside a[href]');
    return;
  }
  await one('.content > section.page > .container > h1.page-title + p.subtext');
  if (route === '/404.html') return one('.page a[href="/"]');
  if (route === '/register-interest/') return one('.register-interest form[method="POST"] input#EMAIL[required]');
  if (route !== '/pricing/') {
    await one('section.page.resource-page');
    if (route.startsWith('/what-is-')) {
      await one('.resource-page .page-hero-image > img.img-fluid[alt]');
      assert(await page.locator('.page-hero-image img').evaluate(img => img.naturalWidth > 0), 'Missing image');
    }
    return;
  }
  await one('fieldset.pricing-periods > .period-switch');
  await one('.plans.with-picker');
  await one('dl.faq');
  const cards = page.locator('.plans > ul.plan');
  assert(await cards.count() >= 2);
  assert.equal(await page.locator('.plan-picker button').count(), await cards.count());
  assert.equal(await page.locator('.plan-picker').isVisible(), width < 768);
  for (const card of await cards.all()) {
    assert.equal(await card.locator('li > h3').count(), 1);
    assert.equal(await card.locator('.pricing-cta .button a[href]:visible').count(), 1);
  }
  for (const period of host === 'www.obstracts.com' ? ['year', 'month', 'lifetime'] : ['year', 'month']) {
    const input = page.locator('.period-switch input[value="' + period + '"]');
    if (period !== 'year') await input.check();
    assert(await input.isChecked());
    if (period === 'lifetime') {
      assert.equal(await page.locator('.plans > .plan:visible').count(), 1);
      assert.equal(await page.locator('.plans > .plan:visible h3').innerText(), 'Enterprise');
    }
    assert(await page.locator('.plans .highlighted[data-period="' + period + '"]:visible').count() > 0);
    assert.equal(await page.locator('.plans li[data-period]:not([data-period="' + period + '"]):visible').count(), 0);
  }
}

(async () => {
  const browser = await chromium.launch({channel: 'chrome'});
  try {
    const page = await browser.newPage({reducedMotion: 'reduce'});
    page.setDefaultTimeout(5000);
    await page.route('**/*', request => {
      const url = new URL(request.request().url());
      const file = path.join(root, url.pathname, url.pathname.endsWith('/') ? 'index.html' : '');
      if (url.host !== host || !file.startsWith(root + path.sep) || !fs.existsSync(file)) return request.abort();
      return request.fulfill({path: file});
    });
    for (const route of pages) {
      for (const width of [320, 390, 767, 768, 1280]) {
        try { await check(page, route, width); }
        catch (error) { console.error(host, route, width); throw error; }
      }
      console.log(host, route, 'passed');
    }
  } finally { await browser.close(); }
})();
