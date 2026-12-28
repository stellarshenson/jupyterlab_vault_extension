import { expect, test } from '@jupyterlab/galata';
import { spawn } from 'child_process';
import * as fs from 'fs';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';

/**
 * The Authentication tab end to end: the vault panel authentication button, the
 * four palette commands, the AWS, SAML and OAuth bridge views in the same-origin
 * iframe, the bookmarklet round trips and the CONFIG screen. Auth bridge state
 * lives under a temporary HOME seeded by jupyter_server_test_config.py, never the
 * developer's.
 */

const PORT = process.env.JUPYTER_TEST_PORT || '8888';
const PANEL_ID = 'jp-passkey-vault';
const AUTH_TAB_ID = 'jp-passkey-auth';
const C = 'jp-PasskeyVaultPanel';
const AUTH_ROUTE = '/jupyterlab-vault-extension/auth';
const AUTH_PAGE = '/jupyterlab-vault-extension/auth/page';

/** Keep in lockstep with jupyter_server_test_config.py. */
const AUTH_HOME = path.resolve(
  __dirname,
  '..',
  '.tmp-passkey-state',
  'auth-home'
);
const AUTH_DATA = path.join(AUTH_HOME, '.cache', 'aws-authentication');
const AUTH_CONFIG = path.join(AUTH_HOME, '.aws', 'config');
const AUTH_STATE = path.join(AUTH_DATA, 'aws-login-bridge-state.json');
const AUTH_CACHE = path.join(AUTH_DATA, 'cache.json');
const VAULT_DIR = path.resolve(__dirname, '..', '.tmp-passkey-vault');

const SEED_CONFIG = `[profile portal-cached]
region = eu-north-1
portal_account_id = 100000000004
portal_role_name = AWSAdministratorAccess
portal_start_url = https://acct.portal.eu-north-1.app.aws/start/

[profile portal-bare]
region = eu-north-1
portal_account_id = 100000000004
portal_role_name = AWSAdministratorAccess
portal_start_url = https://bare.portal.eu-north-1.app.aws/start/

[profile saml-one]
region = eu-north-1
azure_tenant_id = 11111111-2222-3333-4444-555555555555
azure_app_id_uri = api://app
azure_default_role_arn = arn:aws:iam::100000000004:role/AWSAdministratorAccess
azure_default_duration_hours = 12

[profile static-one]
region = eu-north-1
credential_process = aws-credential-vault static/svc
`;

const SEED_STATE = {
  'portal-cached': {
    token: true,
    auto_renew: false,
    expires: '2099-01-01T00:00:00+00:00',
    issued: '2026-01-01T00:00:00+00:00',
    sso_region: 'eu-north-1',
    start_url: 'https://acct.portal.eu-north-1.app.aws/start/',
    cache_token: true,
    group: 'Demo',
    setup_link: '',
    method: 'portal-token'
  },
  'portal-bare': {
    token: false,
    group: 'Ops',
    method: 'portal-token',
    cache_token: false
  },
  'saml-one': {
    method: 'saml-passkey',
    group: 'Dev',
    expires: '2099-01-01T00:00:00+00:00',
    issued: '2026-01-01T00:00:00+00:00',
    cache_token: false,
    vault_synced: true
  },
  'static-one': {
    added: true,
    method: 'static-vault',
    group: 'Dev'
  }
};

const SEED_CACHE = {
  'portal-cached': {
    kind: 'portal-token',
    token: 'SYNTHETIC-PORTAL-TOKEN',
    sso_region: 'eu-north-1'
  }
};

const SAML_XML =
  '<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol"><Assertion/></Response>';
const SAML_B64 = Buffer.from(SAML_XML).toString('base64');
const SAML_FORM = `SAMLResponse=${encodeURIComponent(
  SAML_B64
)}&RelayState=RELAYMARK`;

const COMMAND_BY_VIEW: Record<string, string> = {
  chooser: 'passkey:auth-open',
  aws: 'passkey:auth-aws',
  saml: 'passkey:auth-saml',
  oauth: 'passkey:auth-oauth'
};

const COMMANDS = [
  ['passkey:auth-open', 'Open authentication', 'chooser'],
  ['passkey:auth-aws', 'Open AWS bridge', 'aws'],
  ['passkey:auth-saml', 'Open SAML bridge', 'saml'],
  ['passkey:auth-oauth', 'Open OAuth bridge', 'oauth']
] as const;

test.use({ autoGoto: false });
test.setTimeout(120000);

function resetAuth(kind: 'seeded' | 'empty' = 'seeded'): void {
  fs.mkdirSync(path.dirname(AUTH_CONFIG), { recursive: true });
  fs.mkdirSync(AUTH_DATA, { recursive: true });
  if (kind === 'empty') {
    fs.writeFileSync(AUTH_CONFIG, '');
    fs.writeFileSync(AUTH_STATE, '{}\n');
    return;
  }
  fs.writeFileSync(AUTH_CONFIG, SEED_CONFIG);
  fs.writeFileSync(AUTH_STATE, JSON.stringify(SEED_STATE, null, 2) + '\n');
  // At server start-up this file is what puts portal-cached in the bridge token
  // cache; writing it again keeps the fixture complete for the record.
  fs.writeFileSync(AUTH_CACHE, JSON.stringify(SEED_CACHE) + '\n');
}

function resetVault(): void {
  fs.rmSync(VAULT_DIR, { recursive: true, force: true });
}

function panel(page: any) {
  return page.locator(`#${PANEL_ID}`);
}

function authFrame(page: any) {
  return page.frameLocator('iframe[title="Authentication"]');
}

function authTabs(page: any) {
  return page
    .locator('#jp-main-dock-panel .lm-TabBar-tab')
    .filter({ hasText: 'Authentication' });
}

async function expectAuthTabIsCurrent(page: any): Promise<void> {
  await expect(authTabs(page)).toHaveClass(/jp-mod-current/);
  const current = page.locator(
    '#jp-main-dock-panel .lm-TabBar-tab.jp-mod-current'
  );
  await expect(current).toHaveCount(1);
  await expect(current).toContainText('Authentication');
}

async function runCommand(page: any, id: string): Promise<void> {
  await page.evaluate(
    (cmd: string) => (window as any).jupyterapp.commands.execute(cmd),
    id
  );
}

async function openLab(
  page: any,
  kind: 'seeded' | 'empty' = 'seeded'
): Promise<void> {
  resetAuth(kind);
  resetVault();
  await page.goto('?reset');
  await page.waitForSelector('#jp-main-dock-panel');
  await page.waitForFunction(() => {
    const app = (window as any).jupyterapp;
    return (
      !!app &&
      app.commands.hasCommand('passkey:auth-open') &&
      app.commands.hasCommand('passkey:auth-aws') &&
      app.commands.hasCommand('passkey:auth-saml') &&
      app.commands.hasCommand('passkey:auth-oauth')
    );
  });
}

async function openVaultPanel(page: any): Promise<void> {
  await page.sidebar.openTab(PANEL_ID);
  await expect(panel(page).locator(`.${C}-headerTitle`)).toHaveText('Vault');
}

async function waitAuthReady(page: any): Promise<void> {
  await expect(authFrame(page).locator('html')).toHaveAttribute(
    'data-theme',
    /^(light|dark)$/,
    { timeout: 15000 }
  );
}

async function openAuthView(page: any, view: string): Promise<void> {
  await runCommand(page, COMMAND_BY_VIEW[view]);
  await expect(page.locator(`#${AUTH_TAB_ID}`)).toBeVisible({
    timeout: 15000
  });
  await expect(authFrame(page).locator('#app')).toHaveAttribute(
    'data-view',
    view,
    { timeout: 15000 }
  );
  await waitAuthReady(page);
}

async function postJson(
  page: any,
  action: string,
  body: unknown,
  headers: Record<string, string> = {}
): Promise<{ status: number; body: any }> {
  return page.evaluate(
    async ({
      url,
      body,
      headers
    }: {
      url: string;
      body: string;
      headers: Record<string, string>;
    }) => {
      const xsrf =
        (document.cookie.match(/(?:^|; )_xsrf=([^;]*)/) || [])[1] || '';
      const r = await fetch(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-XSRFToken': xsrf,
          ...headers
        },
        body
      });
      const text = await r.text();
      let parsed: any = text;
      try {
        parsed = JSON.parse(text);
      } catch {
        // keep the text
      }
      return { status: r.status, body: parsed };
    },
    { url: `${AUTH_ROUTE}/${action}`, body: JSON.stringify(body), headers }
  );
}

async function getJson(page: any, action: string): Promise<any> {
  return page.evaluate(async (url: string) => {
    const r = await fetch(url, { cache: 'no-store' });
    return r.json();
  }, `${AUTH_ROUTE}/${action}`);
}

async function startRelay(
  page: any,
  view: 'saml' | 'oauth',
  fields: Record<string, unknown>
): Promise<any> {
  const r = await postJson(page, 'relay-start', { view, ...fields });
  expect(r.status).toBe(200);
  expect(r.body.active).toBe(true);
  return r.body;
}

async function stopRelays(page: any): Promise<void> {
  await page.evaluate(async () => {
    const base = '/jupyterlab-vault-extension/auth';
    for (const view of ['saml', 'oauth']) {
      try {
        const s = await (
          await fetch(`${base}/relay-state?view=${view}`, {
            cache: 'no-store'
          })
        ).json();
        if (s && s.active && s.token) {
          await fetch(`${base}/relay-stop`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-Auth-Relay-Token': s.token
            },
            body: JSON.stringify({ view })
          });
        }
      } catch {
        // a missing relay is clean
      }
    }
  });
}

async function relayWait(
  page: any,
  view: 'saml' | 'oauth',
  token: string
): Promise<any> {
  return page.evaluate(
    async ({ url, token }: { url: string; token: string }) => {
      const r = await fetch(url, {
        cache: 'no-store',
        headers: { 'X-Auth-Relay-Token': token }
      });
      return { status: r.status, body: await r.json() };
    },
    { url: `${AUTH_ROUTE}/relay-wait?view=${view}&timeout=5`, token }
  );
}

async function postVault(
  page: any,
  action: string,
  body: unknown
): Promise<{ status: number; body: any }> {
  return page.evaluate(
    async ({ url, body }: { url: string; body: string }) => {
      const xsrf =
        (document.cookie.match(/(?:^|; )_xsrf=([^;]*)/) || [])[1] || '';
      const r = await fetch(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-XSRFToken': xsrf
        },
        body
      });
      const text = await r.text();
      let parsed: any = text;
      try {
        parsed = JSON.parse(text);
      } catch {
        // keep the text
      }
      return { status: r.status, body: parsed };
    },
    {
      url: `/jupyterlab-vault-extension/vault/${action}`,
      body: JSON.stringify(body)
    }
  );
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const port = (server.address() as net.AddressInfo).port;
      server.close(() => resolve(port));
    });
  });
}

async function injectAndClickBookmarklet(
  page: any,
  href: string,
  id = 'bm-link'
): Promise<void> {
  await page.evaluate(
    ({ href, id }: { href: string; id: string }) => {
      const a = document.createElement('a');
      a.id = id;
      a.href = href;
      a.textContent = 'bookmarklet';
      a.style.cssText = 'position:fixed;top:0;left:0;z-index:2147483647';
      document.body.appendChild(a);
    },
    { href, id }
  );
  // Some bookmarklets close their page while the click is being dispatched.
  await page
    .locator(`#${id}`)
    .click()
    .catch(() => undefined);
}

async function openPopupFromAuthFrame(page: any, url: string): Promise<any> {
  const context = page.page.context();
  const popupPromise = context.waitForEvent('page');
  await authFrame(page)
    .locator('body')
    .evaluate((_body: HTMLElement, url: string) => {
      document.getElementById('mock-open')?.remove();
      const a = document.createElement('a');
      a.id = 'mock-open';
      a.href = url;
      a.target = '_blank';
      a.rel = 'opener';
      a.textContent = 'open';
      a.style.cssText = 'position:fixed;top:0;left:0;z-index:2147483647';
      document.body.appendChild(a);
    }, url);
  await authFrame(page).locator('#mock-open').click();
  const popup = await popupPromise;
  await popup.waitForLoadState('domcontentloaded');
  return popup;
}

async function chooseCommandPalette(page: any, query: string): Promise<any> {
  await page.evaluate(() =>
    (window as any).jupyterapp.commands.execute(
      'apputils:activate-command-palette'
    )
  );
  const palette = page.locator('.lm-CommandPalette:visible').first();
  await expect(palette).toBeVisible({ timeout: 10000 });
  await palette.locator('.lm-CommandPalette-input').fill(query);
  return palette;
}

async function contrastRatios(
  frame: any,
  selectors: string[]
): Promise<{ sel: string; missing: boolean; ratio: number; bg: string }[]> {
  return frame
    .locator('html')
    .evaluate((_el: HTMLElement, selectors: string[]) => {
      const canvas = document.createElement('canvas');
      canvas.width = canvas.height = 1;
      const ctx = canvas.getContext('2d')!;
      const rgb = (color: string, over?: string): [number, number, number] => {
        if (over) {
          ctx.fillStyle = over;
          ctx.fillRect(0, 0, 1, 1);
        }
        ctx.fillStyle = color;
        ctx.fillRect(0, 0, 1, 1);
        const d = ctx.getImageData(0, 0, 1, 1).data;
        return [d[0], d[1], d[2]];
      };
      const lum = ([r, g, b]: number[]): number => {
        const f = (v: number) => {
          v /= 255;
          return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
        };
        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
      };
      const bgOf = (el: Element): string => {
        let node: Element | null = el;
        while (node) {
          const bg = getComputedStyle(node).backgroundColor;
          if (bg && bg !== 'transparent' && bg !== 'rgba(0, 0, 0, 0)') {
            return bg;
          }
          node = node.parentElement;
        }
        return 'rgb(255, 255, 255)';
      };
      return selectors.map(sel => {
        const el = document.querySelector(sel) as HTMLElement | null;
        if (!el) {
          return { sel, missing: true, ratio: 0, bg: '' };
        }
        const bg = bgOf(el);
        const bgRgb = rgb(bg);
        const fgRgb = rgb(getComputedStyle(el).color, bg);
        const l1 = lum(bgRgb);
        const l2 = lum(fgRgb);
        const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
        return { sel, missing: false, ratio, bg };
      });
    }, selectors);
}

async function expectContrast(frame: any, selectors: string[]): Promise<void> {
  const rows = await contrastRatios(frame, selectors);
  for (const row of rows) {
    expect(row.missing, row.sel).toBe(false);
    expect(row.ratio, row.sel).toBeGreaterThanOrEqual(4.5);
  }
}

async function tokensOf(page: any, frame: any): Promise<any> {
  const parent = await page.evaluate(() => {
    const cs = getComputedStyle(document.documentElement);
    return {
      layout0: cs.getPropertyValue('--jp-layout-color0').trim(),
      layout1: cs.getPropertyValue('--jp-layout-color1').trim(),
      ui0: cs.getPropertyValue('--jp-ui-font-color0').trim()
    };
  });
  const child = await frame.locator('html').evaluate(() => {
    const cs = getComputedStyle(document.documentElement);
    return {
      layout0: cs.getPropertyValue('--jp-layout-color0').trim(),
      layout1: cs.getPropertyValue('--jp-layout-color1').trim(),
      ui0: cs.getPropertyValue('--jp-ui-font-color0').trim(),
      theme: document.documentElement.dataset.theme
    };
  });
  return { parent, child };
}

test.afterEach(async ({ page }) => {
  await stopRelays(page).catch(() => undefined);
});

test('ACC-AUTHUI-484-AUTHUI-KEY - the header holds the shield-with-checkmark authentication button styled like the other header buttons in order +, authentication, lock, filter, refresh, settings', async ({
  page
}) => {
  await openLab(page);
  await openVaultPanel(page);
  const header = panel(page).locator(`.${C}-header`);
  const buttons = header.locator('button');
  await expect(buttons).toHaveCount(6);
  const titles = await buttons.evaluateAll((els: HTMLElement[]) =>
    els.map(el => el.title)
  );
  expect(titles).toEqual([
    'Add an entry',
    'Open authentication',
    'Lock the vault',
    'Filter entries',
    'Refresh',
    'Vault settings and security'
  ]);
  const auth = panel(page).getByRole('button', { name: 'Open authentication' });
  await expect(auth).toBeVisible();
  await expect(auth).toBeEnabled();
  await expect(auth).toHaveAttribute('title', 'Open authentication');
  await expect(auth).toHaveAttribute('aria-label', 'Open authentication');
  const look = await auth.evaluate((button: HTMLElement) => {
    const refreshButton = button.parentElement!.querySelector(
      'button[title="Refresh"]'
    ) as HTMLButtonElement;
    const svg = button.querySelector('svg') as SVGSVGElement;
    const icon = svg.querySelector('path') as SVGPathElement;
    const refreshIcon = refreshButton.querySelector(
      'svg path'
    ) as SVGPathElement;
    const styleOf = (el: Element) => {
      const style = getComputedStyle(el);
      return {
        color: style.color,
        boxShadow: style.boxShadow,
        borderColor: style.borderColor,
        backgroundColor: style.backgroundColor
      };
    };
    const probe = document.createElement('span');
    probe.style.color = 'var(--jp-inverse-layout-color3)';
    document.body.appendChild(probe);
    const expectedFill = getComputedStyle(probe).color;
    probe.remove();
    const iconBox = icon.getBBox();
    return {
      viewBox: svg.getAttribute('viewBox'),
      d: icon.getAttribute('d'),
      className: icon.getAttribute('class') ?? '',
      fill: getComputedStyle(icon).fill,
      refreshFill: getComputedStyle(refreshIcon).fill,
      expectedFill,
      bboxWidth: iconBox.width,
      bboxHeight: iconBox.height,
      style: styleOf(button),
      refreshStyle: styleOf(refreshButton)
    };
  });
  expect(look.viewBox).toBe('0 0 24 24');
  expect(look.d).toBe(
    'M12 1 3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z'
  );
  expect(look.className).toContain('jp-icon3');
  expect(look.fill).toBe(look.refreshFill);
  expect(look.fill).toBe(look.expectedFill);
  expect(look.bboxHeight).toBeGreaterThan(look.bboxWidth);
  expect(look.style.color).toBe(look.refreshStyle.color);
  expect(look.style.boxShadow).toBe(look.refreshStyle.boxShadow);
  expect(look.style.borderColor).toBe(look.refreshStyle.borderColor);
  expect(look.style.backgroundColor).toBe(look.refreshStyle.backgroundColor);
  expect(look.style.boxShadow).toBe('none');
  expect(look.style.backgroundColor).toBe('rgba(0, 0, 0, 0)');
  const sizes = await buttons.evaluateAll((els: HTMLElement[]) =>
    els.map(el => {
      const box = el.getBoundingClientRect();
      return [box.width, box.height];
    })
  );
  expect(sizes.every(size => size[0] === 24 && size[1] === 24)).toBe(true);
});

test('ACC-AUTHUI-485-AUTHUI-OPEN and ACC-AUTHUI-488-AUTHUI-CHOOSER - the authentication button opens one Authentication tab with Choose a bridge and three cards', async ({
  page
}) => {
  await openLab(page);
  await openVaultPanel(page);
  await panel(page)
    .getByRole('button', { name: 'Open authentication' })
    .click();
  await expect(authTabs(page)).toHaveCount(1, { timeout: 15000 });
  await expect(authTabs(page)).toHaveClass(/lm-mod-current/);
  await expectAuthTabIsCurrent(page);
  await waitAuthReady(page);
  expect(
    await page.evaluate(() => {
      const el = document.querySelector(
        'iframe[title="Authentication"]'
      ) as HTMLIFrameElement | null;
      return (
        document.activeElement === el &&
        el?.contentDocument?.hasFocus() === true
      );
    })
  ).toBe(true);
  await page.keyboard.press('Tab');
  expect(
    await page.evaluate(() => {
      const el = document.querySelector(
        'iframe[title="Authentication"]'
      ) as HTMLIFrameElement | null;
      const inner = el?.contentDocument?.activeElement;
      return document.activeElement === el && inner?.tagName !== 'BODY';
    })
  ).toBe(true);
  const frame = authFrame(page);
  await expect(frame.locator('#chooser-title')).toHaveText('Choose a bridge');
  const cards = frame.locator('.bridge-card');
  await expect(cards).toHaveCount(3);
  await expect(cards.nth(0)).toContainText('AWS Authentication Bridge');
  await expect(cards.nth(1)).toContainText('Generic SAML bridge');
  await expect(cards.nth(2)).toContainText('Generic OAuth bridge');
  const names = [
    'Open AWS Authentication Bridge',
    'Open Generic SAML bridge',
    'Open Generic OAuth bridge'
  ];
  for (let i = 0; i < 3; i++) {
    await expect(cards.nth(i).locator('.bridge-status')).toHaveText(/\S/);
    await expect(
      cards.nth(i).getByRole('button', { name: names[i] })
    ).toBeVisible();
    await expect(
      cards.nth(i).getByRole('button', { name: names[i] })
    ).toHaveText('Open');
  }
  const iframe = page.locator('iframe[title="Authentication"]');
  await expect(iframe).toHaveAttribute('title', 'Authentication');
  await expect(iframe).toHaveAttribute('aria-label', 'Authentication');
});

test('ACC-AUTHUI-486-AUTHUI-REUSE - the authentication button and the command reuse the single Authentication tab', async ({
  page
}) => {
  await openLab(page);
  await openVaultPanel(page);
  const auth = panel(page).getByRole('button', { name: 'Open authentication' });
  await auth.click();
  await expect(authTabs(page)).toHaveCount(1, { timeout: 15000 });
  await expect(authFrame(page).locator('#app')).toHaveAttribute(
    'data-view',
    'chooser'
  );
  await waitAuthReady(page);
  await page.evaluate(() => {
    (window as any).__authFrameEl = document.querySelector(
      'iframe[title="Authentication"]'
    );
  });
  const otherTab = page
    .locator('#jp-main-dock-panel .lm-TabBar-tab')
    .filter({ hasNotText: 'Authentication' })
    .first();
  await otherTab.click();
  await expect(otherTab).toHaveClass(/jp-mod-current/);
  await authTabs(page).click();
  await expectAuthTabIsCurrent(page);
  expect(
    await page.evaluate(
      () =>
        document.activeElement ===
        document.querySelector('iframe[title="Authentication"]')
    )
  ).toBe(true);
  await runCommand(page, 'passkey:auth-open');
  await expect(authTabs(page)).toHaveCount(1);
  await expect(authTabs(page)).toHaveClass(/lm-mod-current/);
  await expectAuthTabIsCurrent(page);
  await runCommand(page, 'passkey:auth-aws');
  await expect(authFrame(page).locator('#app')).toHaveAttribute(
    'data-view',
    'aws'
  );
  await expect(authTabs(page)).toHaveCount(1);
  await auth.click();
  await expect(authFrame(page).locator('#app')).toHaveAttribute(
    'data-view',
    'chooser'
  );
  await expect(authTabs(page)).toHaveCount(1);
  await expect(authTabs(page)).toHaveClass(/lm-mod-current/);
  expect(
    await page.evaluate(
      () =>
        (window as any).__authFrameEl ===
        document.querySelector('iframe[title="Authentication"]')
    )
  ).toBe(true);
});

test('ACC-AUTHUI-487-AUTHUI-SURFACE - opening Authentication keeps the vault panel and adds no sidebar tab or activity icon', async ({
  page
}) => {
  await openLab(page);
  const init = await postVault(page, 'init', {
    recovery: 'auth ui recovery phrase'
  });
  expect(init.status).toBe(204);
  const add = await postVault(page, 'entries', {
    name: 'demo-entry',
    fields: { username: 'demo-user', password: 'secret', category: 'Demo' }
  });
  expect(add.status).toBe(204);
  await openVaultPanel(page);
  await panel(page).getByRole('button', { name: 'Refresh' }).click();
  await expect(panel(page).locator(`.${C}-stateText`)).toContainText(
    'Unlocked',
    { timeout: 20000 }
  );
  await expect(
    panel(page).getByRole('button', { name: /demo-entry/ })
  ).toBeVisible();
  await runCommand(page, 'passkey:auth-open');
  await expect(authFrame(page).locator('#app')).toHaveAttribute(
    'data-view',
    'chooser'
  );
  await expect(panel(page).locator(`.${C}-headerTitle`)).toHaveText('Vault');
  await expect(
    panel(page).getByRole('button', { name: /demo-entry/ })
  ).toBeVisible();
  for (const name of [
    'Add an entry',
    'Open authentication',
    'Lock the vault',
    'Filter entries',
    'Refresh',
    'Vault settings and security'
  ]) {
    await expect(panel(page).getByRole('button', { name })).toBeVisible();
  }
  const sideTabs = await page
    .locator('.lm-TabBar.jp-SideBar .lm-TabBar-tab')
    .evaluateAll((tabs: HTMLElement[]) =>
      tabs.map(tab => ({
        id: tab.dataset.id ?? '',
        title: tab.title,
        text: (tab.textContent ?? '').trim(),
        aria: tab.getAttribute('aria-label') ?? ''
      }))
    );
  expect(
    sideTabs.filter(tab =>
      /auth/i.test(`${tab.id} ${tab.title} ${tab.text} ${tab.aria}`)
    )
  ).toEqual([]);
  await expect(authTabs(page)).toHaveCount(1);
});

test('ACC-AUTHUI-489-AUTHUI-CARD - each chooser card Open shows its bridge view in the same Authentication tab', async ({
  page
}) => {
  await openLab(page);
  await openAuthView(page, 'chooser');
  const frame = authFrame(page);
  const cards = [
    ['aws', 'Open AWS Authentication Bridge'],
    ['saml', 'Open Generic SAML bridge'],
    ['oauth', 'Open Generic OAuth bridge']
  ] as const;
  for (const [view, openName] of cards) {
    await openAuthView(page, 'chooser');
    await frame.getByRole('button', { name: openName }).click();
    await expect(frame.locator('#app')).toHaveAttribute('data-view', view);
    const search = await frame.locator('body').evaluate(() => location.search);
    expect(new URLSearchParams(search).get('view')).toBe(view);
    await expect(authTabs(page)).toHaveCount(1);
    await expect(authTabs(page)).toHaveClass(/lm-mod-current/);
    await expect(page.locator(`#${AUTH_TAB_ID}`)).toBeVisible();
  }
});

test('ACC-AUTHUI-490-AUTHUI-SIDEBAR - every bridge view has three rows, CONFIG, the selected row and groups under AWS only', async ({
  page
}) => {
  await openLab(page);
  await openAuthView(page, 'aws');
  const frame = authFrame(page);
  const nav = frame.locator('nav.al-side');
  await expect(nav).toBeVisible();
  await expect(
    frame.locator('nav.al-side button[data-bridge-nav]')
  ).toHaveCount(3);
  await expect(frame.locator('#nav-aws')).toContainText('AWS bridge');
  await expect(frame.locator('#nav-saml')).toContainText('Generic SAML bridge');
  await expect(frame.locator('#nav-oauth')).toContainText(
    'Generic OAuth bridge'
  );
  await expect(frame.locator('#nav-config')).toContainText('CONFIG');
  await expect(frame.locator('#nav-aws')).toHaveClass(/is-selected/);
  await expect(frame.locator('#nav-aws')).toHaveAttribute(
    'aria-current',
    'page'
  );
  const groups = frame.locator('#groups .al-group');
  await expect(groups).toHaveCount(3);
  const labels = await frame
    .locator('#groups .al-group-head')
    .evaluateAll((heads: HTMLElement[]) =>
      heads.map(head => (head.querySelector('span')?.textContent ?? '').trim())
    );
  expect(labels.sort()).toEqual(['Demo', 'Dev', 'Ops']);
  await frame.locator('#nav-saml').click();
  await expect(frame.locator('#app')).toHaveAttribute('data-view', 'saml');
  await expect(frame.locator('#nav-saml')).toHaveClass(/is-selected/);
  await expect(frame.locator('#nav-saml')).toHaveAttribute(
    'aria-current',
    'page'
  );
  await expect(frame.locator('#groups')).toBeHidden();
  await expect(frame.locator('#groups .al-group')).toHaveCount(0);
  await expect(frame.locator('#nav-config')).toBeVisible();
  await frame.locator('#nav-oauth').click();
  await expect(frame.locator('#app')).toHaveAttribute('data-view', 'oauth');
  await expect(frame.locator('#nav-oauth')).toHaveClass(/is-selected/);
  await expect(frame.locator('#nav-oauth')).toHaveAttribute(
    'aria-current',
    'page'
  );
  await expect(frame.locator('#groups .al-group')).toHaveCount(0);
  await expect(frame.locator('#nav-config')).toBeVisible();
});

test('ACC-AUTHUI-491-AUTHUI-MASTER - the AWS master view shows the four bands and ten row labels', async ({
  page
}) => {
  await openLab(page);
  await openAuthView(page, 'aws');
  const frame = authFrame(page);
  await frame.locator('.al-acct[data-profile="portal-cached"]').click();
  await expect(frame.locator('#view-account')).toBeVisible();
  const bands = await frame
    .locator('#view-account .al-band')
    .evaluateAll((els: HTMLElement[]) => els.map(el => el.textContent?.trim()));
  expect(bands).toEqual([
    'Profile',
    'Authentication method',
    'Session',
    'How to sign in'
  ]);
  const labels = await frame
    .locator('#view-account .al-row')
    .evaluateAll((rows: HTMLElement[]) =>
      rows
        .filter(row => row.offsetParent !== null)
        .map(row => (row.querySelector('.al-label')?.textContent ?? '').trim())
    );
  expect(labels).toEqual([
    'Account',
    'Role',
    'Region',
    'Best method',
    'Fallback',
    'Session',
    'Credentials',
    'Renewal',
    'Token',
    'Auto-renew'
  ]);
  await expect(frame.locator('#account')).toHaveText('100000000004');
  await expect(frame.locator('#role')).toHaveText('AWSAdministratorAccess');
  await expect(frame.locator('#region')).toHaveText('eu-north-1');
  await expect(frame.locator('#best-method')).toHaveAttribute(
    'data-method',
    'portal-token'
  );
});

test('ACC-AUTHUI-492-AUTHUI-EMPTY - with no profiles the chooser keeps three cards and the AWS view names CONFIG', async ({
  page
}) => {
  await openLab(page, 'empty');
  await openVaultPanel(page);
  await panel(page)
    .getByRole('button', { name: 'Open authentication' })
    .click();
  await waitAuthReady(page);
  const frame = authFrame(page);
  await expect(frame.locator('.bridge-card')).toHaveCount(3);
  await expect(frame.locator('#chooser-status-aws')).toHaveText(
    'No profiles yet'
  );
  await expect(frame.locator('#chooser-status-saml')).toHaveText(
    'No sign-in waiting'
  );
  await expect(frame.locator('#chooser-status-oauth')).toHaveText(
    'No sign-in waiting'
  );
  await frame
    .getByRole('button', { name: 'Open AWS Authentication Bridge' })
    .click();
  await expect(frame.locator('#app')).toHaveAttribute('data-view', 'aws');
  await expect(frame.locator('#view-dashboard')).toBeVisible();
  await expect(frame.locator('#dash-empty')).toContainText('No profiles yet');
  await expect(frame.locator('#dash-empty')).toContainText(
    'Open CONFIG in the footer to add a profile.'
  );
  await expect(frame.locator('#nav-config')).toContainText('CONFIG');
  await expect(frame.locator('#groups .al-group')).toHaveCount(0);
});

test('ACC-AUTHUI-493-AUTHUI-SAML - the Generic SAML bridge shows its address field, Sign in, Sign-in to lab, Copy, paste section, Deliver and status', async ({
  page
}) => {
  await openLab(page);
  await openAuthView(page, 'saml');
  const frame = authFrame(page);
  await expect(frame.locator('#view-saml')).toBeVisible();
  await expect(frame.locator('label[for="saml-address"]')).toHaveText(
    'Sign-in address'
  );
  await expect(frame.locator('#saml-address')).toBeVisible();
  await expect(frame.locator('#saml-sign-in')).toHaveText('Sign in');
  await expect(frame.locator('#saml-bm')).toContainText('Sign-in to lab');
  await expect(frame.locator('button[data-copy="saml-bm"]')).toHaveText('Copy');
  await expect(frame.locator('#saml-card')).toContainText(
    '2. Paste the answer'
  );
  await expect(frame.locator('#saml-answer')).toBeVisible();
  await expect(frame.locator('#saml-deliver')).toHaveText('Deliver');
  await expect(frame.locator('#saml-status')).toBeVisible();
  await expect(frame.locator('#saml-status')).toHaveAttribute('role', 'status');
  await expect(frame.locator('#saml-status-text')).toHaveText(
    'Waiting for a sign-in address.'
  );
});

test('ACC-AUTHUI-494-AUTHUI-OAUTH and ACC-OAUTH-528-OAUTH-PASTE - the Generic OAuth bridge shows its labels and a pasted callback address shows Delivered', async ({
  page
}) => {
  await openLab(page);
  await openAuthView(page, 'oauth');
  const frame = authFrame(page);
  await expect(frame.locator('#view-oauth')).toBeVisible();
  await expect(frame.locator('label[for="oauth-address"]')).toHaveText(
    'Sign-in address'
  );
  await expect(frame.locator('#oauth-address')).toBeVisible();
  await expect(frame.locator('#oauth-sign-in')).toHaveText('Sign in');
  await expect(frame.locator('#oauth-bm')).toContainText('Sign-in to lab');
  await expect(frame.locator('button[data-copy="oauth-bm"]')).toHaveText(
    'Copy'
  );
  await expect(frame.locator('#oauth-card')).toContainText(
    '2. Paste the answer'
  );
  await expect(frame.locator('#oauth-answer')).toBeVisible();
  await expect(frame.locator('#oauth-deliver')).toHaveText('Deliver');
  await expect(frame.locator('#oauth-status')).toHaveAttribute(
    'role',
    'status'
  );
  const port = await freePort();
  const callback = `http://127.0.0.1:${port}/callback`;
  const address = `https://idp.example.test/authorize?redirect_uri=${encodeURIComponent(
    callback
  )}&state=STATEONE`;
  await startRelay(page, 'oauth', {
    mode: 'oauth',
    name: 'auth-relay oauth',
    address
  });
  await expect(frame.locator('#oauth-address')).toHaveValue(address, {
    timeout: 15000
  });
  expect(
    await frame.locator('#oauth-address').evaluate((el: any) => el.readOnly)
  ).toBe(true);
  await expect(frame.locator('#oauth-status-text')).toContainText('Ready.');
  const answer = `${callback}?code=CODEONE&state=STATEONE`;
  await frame.locator('#oauth-answer').fill(answer);
  await frame.locator('#oauth-deliver').click();
  await expect(frame.locator('#oauth-status-text')).toHaveText(
    'Answer delivered. Continue in the terminal.',
    { timeout: 10000 }
  );
  await expect(frame.locator('#oauth-status')).toHaveClass(/is-ok/);
  await expect(frame.locator('#oauth-delivered')).toBeVisible();
  await expect(frame.locator('#oauth-delivered')).toContainText('Delivered');
});

test('ACC-AUTHUI-495-AUTHUI-PALETTE and ACC-AUTHUI-543-AUTHCMD - the palette lists the four Authentication commands and each command opens its view', async ({
  page
}) => {
  await openLab(page);
  const registry = await page.evaluate(
    (commands: string[][]) => {
      const app = (window as any).jupyterapp;
      return commands.map(([id]) => ({
        id,
        has: app.commands.hasCommand(id),
        label: app.commands.label(id)
      }));
    },
    COMMANDS.map(([id]) => [id])
  );
  expect(registry.every((entry: any) => entry.has)).toBe(true);
  for (const [id, label] of COMMANDS) {
    expect(registry.find((entry: any) => entry.id === id).label).toBe(label);
  }
  const palette = await chooseCommandPalette(page, 'Authentication');
  await expect(
    palette
      .locator('.lm-CommandPalette-header')
      .filter({ hasText: 'Authentication' })
      .first()
  ).toHaveText('Authentication');
  for (const [id, label] of COMMANDS) {
    const item = palette.locator(
      `.lm-CommandPalette-item[data-command="${id}"]`
    );
    await expect(item).toBeVisible();
    await expect(item).toContainText(label);
  }
  await palette
    .locator('.lm-CommandPalette-item[data-command="passkey:auth-aws"]')
    .click();
  await expect(authFrame(page).locator('#app')).toHaveAttribute(
    'data-view',
    'aws'
  );
  for (const [, , view] of COMMANDS) {
    await runCommand(page, COMMAND_BY_VIEW[view]);
    await expect(authFrame(page).locator('#app')).toHaveAttribute(
      'data-view',
      view
    );
    await expect(authTabs(page)).toHaveCount(1);
  }
});

test('ACC-AUTHUI-496-AUTHUI-THEME - the chooser and AWS bridge stack in one column at 360 px without horizontal overflow in light and dark themes', async ({
  page
}) => {
  await openLab(page);
  await openAuthView(page, 'chooser');
  const frame = authFrame(page);
  await page.evaluate(() => {
    const el = document.querySelector(
      'iframe[title="Authentication"]'
    ) as HTMLElement;
    el.style.width = '360px';
    el.style.height = '900px';
  });
  await page.theme.setLightTheme();
  await expect(frame.locator('html')).toHaveAttribute('data-theme', 'light', {
    timeout: 15000
  });

  const checkChooser = async (): Promise<void> => {
    const layout = await frame.locator('html').evaluate(() => {
      const doc = document.documentElement;
      const grid = document.querySelector('.bridge-grid') as HTMLElement;
      const cards = Array.from(
        document.querySelectorAll('.bridge-card')
      ) as HTMLElement[];
      return {
        inner: window.innerWidth,
        scroll: doc.scrollWidth,
        client: doc.clientWidth,
        bodyScroll: document.body.scrollWidth,
        columns: getComputedStyle(grid).gridTemplateColumns,
        boxes: cards.map(card => {
          const b = card.getBoundingClientRect();
          return { x: b.x, y: b.y, w: b.width, h: b.height };
        })
      };
    });
    expect(layout.inner).toBe(360);
    expect(layout.scroll).toBeLessThanOrEqual(layout.client + 1);
    expect(layout.bodyScroll).toBeLessThanOrEqual(layout.client + 1);
    expect(layout.columns.trim().split(/\s+/).length).toBe(1);
    expect(layout.boxes).toHaveLength(3);
    for (let i = 1; i < layout.boxes.length; i++) {
      expect(layout.boxes[i].x).toBeCloseTo(layout.boxes[0].x, 0);
      expect(layout.boxes[i].y).toBeGreaterThanOrEqual(
        layout.boxes[i - 1].y + layout.boxes[i - 1].h - 1
      );
    }
    await expectContrast(frame, [
      '#chooser-title',
      '.bridge-card .bridge-name',
      '.bridge-card .bridge-text'
    ]);
  };

  const checkAws = async (): Promise<void> => {
    const cols = await frame
      .locator('#view-dashboard .al-cols')
      .evaluate((el: HTMLElement) => getComputedStyle(el).gridTemplateColumns);
    expect(cols.trim().split(/\s+/).length).toBe(1);
    await frame.locator('.al-acct[data-profile="portal-cached"]').click();
    await expect(frame.locator('#view-account')).toBeVisible();
    const layout = await frame.locator('html').evaluate(() => {
      const doc = document.documentElement;
      const rows = Array.from(
        document.querySelectorAll('#view-account .al-row')
      ) as HTMLElement[];
      const visible = rows.filter(row => row.offsetParent !== null);
      return {
        inner: window.innerWidth,
        scroll: doc.scrollWidth,
        client: doc.clientWidth,
        bodyScroll: document.body.scrollWidth,
        pairs: visible.map(row => {
          const label = row.querySelector('.al-label') as HTMLElement | null;
          const value = row.querySelector('.al-value') as HTMLElement | null;
          if (!label || !value) {
            return null;
          }
          return {
            label: (label.textContent ?? '').trim(),
            labelX: label.getBoundingClientRect().x,
            valueX: value.getBoundingClientRect().x
          };
        })
      };
    });
    expect(layout.inner).toBe(360);
    expect(layout.scroll).toBeLessThanOrEqual(layout.client + 1);
    expect(layout.bodyScroll).toBeLessThanOrEqual(layout.client + 1);
    const pairs = (
      layout.pairs as { label: string; labelX: number; valueX: number }[]
    ).filter(Boolean);
    expect(pairs.length).toBeGreaterThanOrEqual(8);
    for (const row of pairs) {
      expect(Math.abs(row.valueX - row.labelX), row.label).toBeLessThanOrEqual(
        1
      );
    }
    await expectContrast(frame, [
      '#view-account .al-band',
      '#view-account .al-row .al-label',
      '#view-account .al-row .al-value'
    ]);
  };

  const light = await tokensOf(page, frame);
  expect(light.child.theme).toBe('light');
  expect(light.child.layout1).toBe(light.parent.layout1);
  expect(light.child.ui0).toBe(light.parent.ui0);
  const colors = await frame.locator('html').evaluate(() => {
    const probe = (prop: string, cssProp: string): string => {
      const span = document.createElement('span');
      (span.style as any)[cssProp] = `var(${prop})`;
      span.style.display = 'none';
      document.body.appendChild(span);
      const value = getComputedStyle(span)[cssProp as any] as string;
      span.remove();
      return value;
    };
    return {
      titleColor: getComputedStyle(
        document.querySelector('#chooser-title') as HTMLElement
      ).color,
      ui0: probe('--jp-ui-font-color0', 'color'),
      cardBg: getComputedStyle(
        document.querySelector('.bridge-card') as HTMLElement
      ).backgroundColor,
      layout1: probe('--jp-layout-color1', 'backgroundColor')
    };
  });
  expect(colors.titleColor).toBe(colors.ui0);
  expect(colors.cardBg).toBe(colors.layout1);
  await checkChooser();
  await openAuthView(page, 'aws');
  await checkAws();

  await page.theme.setDarkTheme();
  await expect(frame.locator('html')).toHaveAttribute('data-theme', 'dark', {
    timeout: 15000
  });
  await expect
    .poll(
      async () => {
        const t = await tokensOf(page, frame);
        return t.child.layout1 === t.parent.layout1 && t.child.theme === 'dark';
      },
      { timeout: 10000 }
    )
    .toBe(true);
  await openAuthView(page, 'chooser');
  await expect(frame.locator('html')).toHaveAttribute('data-theme', 'dark', {
    timeout: 15000
  });
  await checkChooser();
  await openAuthView(page, 'aws');
  await checkAws();
});

test('ACC-AUTHUI-497-AUTHUI-A11Y - controls are named buttons reachable by Tab and activated by Enter or Space', async ({
  page
}) => {
  await openLab(page);
  await openAuthView(page, 'chooser');
  const frame = authFrame(page);
  const controls = await frame.locator('body').evaluate(() =>
    Array.from(
      document.querySelectorAll(
        'button, [role="button"], [role="tab"], a[href]'
      )
    )
      .filter(el => (el as HTMLElement).offsetParent !== null)
      .map(el => ({
        tag: el.tagName,
        name: (
          el.getAttribute('aria-label') ||
          el.textContent ||
          el.getAttribute('title') ||
          ''
        ).trim()
      }))
  );
  expect(controls.length).toBeGreaterThanOrEqual(3);
  for (const control of controls) {
    expect(control.name, JSON.stringify(control)).not.toBe('');
    expect(['BUTTON', 'A'], JSON.stringify(control)).toContain(control.tag);
  }
  for (const name of [
    'Open AWS Authentication Bridge',
    'Open Generic SAML bridge',
    'Open Generic OAuth bridge'
  ]) {
    expect(controls.some(control => control.name === name)).toBe(true);
  }
  await frame.locator('#chooser-title').click();
  let focused = '';
  for (let i = 0; i < 8 && focused !== 'Open AWS Authentication Bridge'; i++) {
    await page.keyboard.press('Tab');
    focused = await frame
      .locator('body')
      .evaluate(
        () =>
          (document.activeElement as HTMLElement)?.getAttribute('aria-label') ??
          ''
      );
  }
  expect(focused).toBe('Open AWS Authentication Bridge');
  await page.keyboard.press('Enter');
  await expect(frame.locator('#app')).toHaveAttribute('data-view', 'aws');
  // Tab through the AWS view to the footer CONFIG button and activate it.
  await frame.locator('#nav-aws').focus();
  let onConfig = false;
  for (let i = 0; i < 30 && !onConfig; i++) {
    await page.keyboard.press('Tab');
    onConfig = await frame
      .locator('body')
      .evaluate(
        () => (document.activeElement as HTMLElement)?.id === 'nav-config'
      );
  }
  expect(onConfig).toBe(true);
  await page.keyboard.press('Enter');
  await expect(frame.locator('#view-config')).toBeVisible();
  // Back to the chooser and activate the SAML card with Space.
  await openAuthView(page, 'chooser');
  await frame.locator('#chooser-title').click();
  let onSaml = false;
  for (let i = 0; i < 8 && !onSaml; i++) {
    await page.keyboard.press('Tab');
    onSaml = await frame
      .locator('body')
      .evaluate(
        () =>
          (document.activeElement as HTMLElement)?.getAttribute(
            'aria-label'
          ) === 'Open Generic SAML bridge'
      );
  }
  expect(onSaml).toBe(true);
  await page.keyboard.press('Space');
  await expect(frame.locator('#app')).toHaveAttribute('data-view', 'saml');
  // Enter on Sign in activates its handler and names the unreadable address.
  await frame.locator('#saml-card .relay-body').click();
  let onSignIn = false;
  for (let i = 0; i < 25 && !onSignIn; i++) {
    await page.keyboard.press('Tab');
    onSignIn = await frame
      .locator('body')
      .evaluate(
        () => (document.activeElement as HTMLElement)?.id === 'saml-sign-in'
      );
  }
  expect(onSignIn).toBe(true);
  await page.keyboard.press('Enter');
  await expect(frame.locator('#saml-status-text')).toContainText(
    'This address is not complete'
  );
});

test('ACC-AUTHUI-498-AUTHUI-BOOKMARKLET - AWS portal to lab and AWS SAML to lab deliver to the auth routes and never to port 8765', async ({
  page,
  context
}) => {
  const portalPosts: any[] = [];
  const samlPosts: any[] = [];
  const no8765: string[] = [];
  context.on('request', req => {
    if (req.url().includes('8765')) {
      no8765.push(req.url());
    }
  });
  await context.route(
    '**/jupyterlab-vault-extension/auth/portal',
    async route => {
      const req = route.request();
      if (req.method() !== 'POST') {
        return route.continue();
      }
      portalPosts.push({ url: req.url(), data: req.postDataJSON() });
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          profile: 'portal-cached',
          role: 'AWSAdministratorAccess',
          expires: '2099-01-01T00:00:00+00:00',
          token: true
        })
      });
    }
  );
  await context.route(
    '**/jupyterlab-vault-extension/auth/saml',
    async route => {
      const req = route.request();
      if (req.method() !== 'POST') {
        return route.continue();
      }
      samlPosts.push({ url: req.url(), data: req.postDataJSON() });
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          profile: 'saml-one',
          role: 'AWSAdministratorAccess',
          expires: '2099-01-01T00:00:00+00:00'
        })
      });
    }
  );
  await context.route(
    /^https:\/\/acct\.portal\.eu-north-1\.app\.aws\/start/,
    route =>
      route.fulfill({
        status: 200,
        contentType: 'text/html',
        body: `<!doctype html><html><body><script>document.cookie='x-amz-sso_authn=SYNTHETIC-PORTAL-TOKEN; path=/'</script><h1>Mock access portal</h1></body></html>`
      })
  );
  await context.route(/^https:\/\/signin\.aws\.amazon\.com\/saml/, route =>
    route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: `<!doctype html><html><body><h1>Select a role</h1><input name="SAMLResponse" value="${SAML_B64}"></body></html>`
    })
  );
  await openLab(page);
  await openAuthView(page, 'aws');
  const frame = authFrame(page);
  await frame.locator('.al-acct[data-profile="portal-cached"]').click();
  await expect(frame.locator('#view-account')).toBeVisible();
  const pbmHref = await frame.locator('#pbm').getAttribute('href');
  expect(pbmHref ?? '').toMatch(/^javascript:/);
  const portalPopup = await openPopupFromAuthFrame(
    page,
    'https://acct.portal.eu-north-1.app.aws/start/'
  );
  await injectAndClickBookmarklet(portalPopup, pbmHref ?? '');
  await expect.poll(() => portalPosts.length, { timeout: 15000 }).toBe(1);
  expect(portalPosts[0].url).toMatch(
    /\/jupyterlab-vault-extension\/auth\/portal$/
  );
  expect(portalPosts[0].data.profile).toBe('portal-cached');
  expect(portalPosts[0].data.payload.token).toBe('SYNTHETIC-PORTAL-TOKEN');
  expect(portalPosts[0].data.payload.sso_region).toBe('eu-north-1');
  expect(portalPosts[0].data.payload.start_url).toBe(
    'https://acct.portal.eu-north-1.app.aws/start/'
  );
  await portalPopup.close().catch(() => undefined);

  await frame.locator('.al-acct[data-profile="saml-one"]').click();
  await expect(frame.locator('.al-acct-title')).toHaveText('saml-one');
  const bmHref = await frame.locator('#bm').getAttribute('href');
  expect(bmHref ?? '').toMatch(/^javascript:/);
  const awsPopup = await openPopupFromAuthFrame(
    page,
    'https://signin.aws.amazon.com/saml'
  );
  await injectAndClickBookmarklet(awsPopup, bmHref ?? '');
  await expect.poll(() => samlPosts.length, { timeout: 15000 }).toBe(1);
  expect(samlPosts[0].url).toMatch(/\/jupyterlab-vault-extension\/auth\/saml$/);
  expect(samlPosts[0].data.profile).toBe('saml-one');
  expect(samlPosts[0].data.saml).toBe(SAML_B64);
  await awsPopup.close().catch(() => undefined);
  expect(no8765).toEqual([]);
});

test('ACC-AUTHUI-499-AUTHUI-OFFLINE - an auth route answering 404 shows one terse error naming the route', async ({
  page,
  context
}) => {
  await context.route(/\/jupyterlab-vault-extension\/auth\/profiles/, route =>
    route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'not found' })
    })
  );
  await openLab(page);
  await openAuthView(page, 'chooser');
  const frame = authFrame(page);
  await expect(frame.locator('#route-error')).toBeVisible({ timeout: 15000 });
  await expect(frame.locator('#route-error')).toHaveText(
    'auth/profiles unavailable (404)'
  );
  const bodyText = await frame.locator('body').innerText();
  expect(bodyText).not.toContain('Traceback');
  expect(bodyText.split('auth/profiles unavailable (404)').length - 1).toBe(1);
});

test('ACC-AUTHUI-500-AUTHUI-ICONS - the Token row shows cached then vault-synced icons with names and none on a profile with neither', async ({
  page
}) => {
  await openLab(page);
  await openAuthView(page, 'aws');
  const frame = authFrame(page);
  await frame.locator('.al-acct[data-profile="portal-cached"]').click();
  await expect(frame.locator('#view-account')).toBeVisible();
  const icons = frame.locator('#token-status .al-tok-ico');
  await expect(icons).toHaveCount(2);
  await expect(icons.nth(0)).toHaveClass(/al-tok-cached/);
  await expect(icons.nth(0)).toHaveAttribute(
    'aria-label',
    'Cached secret in bridge memory - click to copy'
  );
  await expect(icons.nth(1)).toHaveClass(/al-tok-vault/);
  await expect(icons.nth(1)).toHaveAttribute(
    'aria-label',
    'Token synced to the vault'
  );
  await frame.locator('.al-acct[data-profile="portal-bare"]').click();
  await expect(frame.locator('.al-acct-title')).toHaveText('portal-bare');
  await expect(frame.locator('#token-status .al-tok-ico')).toHaveCount(0);
  await expect(frame.locator('#token-status')).toContainText('not stored');
});

test('ACC-SAML-513-SAML-ADDR - the SAML view shows the relay address read-only and a second address is refused', async ({
  page
}) => {
  await openLab(page);
  await openAuthView(page, 'saml');
  const frame = authFrame(page);
  const address = 'https://idp.example.test/saml';
  const first = await startRelay(page, 'saml', {
    mode: 'saml',
    name: 'auth-relay saml',
    address
  });
  await expect(frame.locator('#saml-address')).toHaveValue(address, {
    timeout: 15000
  });
  expect(
    await frame.locator('#saml-address').evaluate((el: any) => el.readOnly)
  ).toBe(true);
  await expect(frame.locator('#saml-status-text')).toContainText('Ready.');
  const second = await postJson(page, 'relay-start', {
    view: 'saml',
    mode: 'saml',
    name: 'second',
    address: 'https://idp.example.test/other'
  });
  expect(second.status).toBe(400);
  expect(String(second.body.error)).toContain('already running');
  expect(first.active).toBe(true);
});

test('ACC-SAML-514-SAML-BOOKMARKLET - Sign-in to lab on a SAML response page sends SAMLResponse and RelayState to the auth route', async ({
  page,
  context
}) => {
  const answers: { url: string; data: string }[] = [];
  const no8765: string[] = [];
  context.on('request', req => {
    if (req.url().includes('8765')) {
      no8765.push(req.url());
    }
    if (req.url().endsWith('/auth/relay-answer')) {
      answers.push({ url: req.url(), data: req.postData() ?? '' });
    }
  });
  await context.route(/^https:\/\/idp\.example\.test\/saml/, route =>
    route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: `<!doctype html><html><body><form><input name="SAMLResponse" value="${SAML_B64}"><input name="RelayState" value="RELAYMARK"></form></body></html>`
    })
  );
  await openLab(page);
  await openAuthView(page, 'saml');
  const frame = authFrame(page);
  const bmHref = await frame.locator('#saml-bm').getAttribute('href');
  expect(bmHref ?? '').toMatch(/^javascript:/);
  await startRelay(page, 'saml', {
    mode: 'saml',
    name: 'auth-relay saml',
    address: 'https://idp.example.test/saml'
  });
  await expect(frame.locator('#saml-address')).toHaveValue(
    'https://idp.example.test/saml',
    { timeout: 15000 }
  );
  const popupPromise = context.waitForEvent('page');
  await frame.locator('#saml-sign-in').click();
  const popup = await popupPromise;
  await popup.waitForURL(/idp\.example\.test\/saml/, { timeout: 15000 });
  await popup.waitForLoadState('domcontentloaded');
  await injectAndClickBookmarklet(popup, bmHref ?? '');
  await expect.poll(() => answers.length, { timeout: 15000 }).toBe(1);
  expect(answers[0].url).toMatch(
    /\/jupyterlab-vault-extension\/auth\/relay-answer$/
  );
  const data = JSON.parse(answers[0].data);
  expect(data.view).toBe('saml');
  const form = new URLSearchParams(data.text);
  expect(form.get('SAMLResponse')).toBe(SAML_B64);
  expect(form.get('RelayState')).toBe('RELAYMARK');
  await expect(frame.locator('#saml-status-text')).toContainText(
    'Answer delivered',
    { timeout: 10000 }
  );
  await expect(frame.locator('#saml-delivered')).toBeVisible();
  expect(no8765).toEqual([]);
});

test('ACC-SAML-515-SAML-PASTE and ACC-SAML-516-SAML-REFUSE - paste accepts raw and form answers, refuses wrong answers and leaves the command waiting', async ({
  page
}) => {
  await openLab(page);
  await openAuthView(page, 'saml');
  const frame = authFrame(page);
  const address = 'https://idp.example.test/saml';
  const first = await startRelay(page, 'saml', {
    mode: 'saml',
    name: 'auth-relay saml',
    address
  });
  await expect(frame.locator('#saml-address')).toHaveValue(address, {
    timeout: 15000
  });
  for (const bad of [
    'not-a-saml-response',
    Buffer.from('<Assertion/>').toString('base64')
  ]) {
    await frame.locator('#saml-answer').fill(bad);
    await frame.locator('#saml-deliver').click();
    await expect(frame.locator('#saml-status-text')).toHaveText(
      'This is not a SAML response.',
      { timeout: 10000 }
    );
    await expect(frame.locator('#saml-delivered')).toBeHidden();
    const state = await getJson(page, 'relay-state?view=saml');
    expect(state.status).toBe('ready');
    expect(state.active).toBe(true);
  }
  await frame.locator('#saml-answer').fill(SAML_B64);
  await frame.locator('#saml-deliver').click();
  await expect(frame.locator('#saml-status-text')).toContainText(
    'Answer delivered',
    { timeout: 10000 }
  );
  await expect(frame.locator('#saml-delivered')).toBeVisible();
  const rawWait = await relayWait(page, 'saml', first.token);
  expect(rawWait.status).toBe(200);
  expect(rawWait.body.answer).toBe(SAML_B64);
  expect(rawWait.body.relay_state).toBe('');

  const address2 = 'https://idp.example.test/saml2';
  const second = await startRelay(page, 'saml', {
    mode: 'saml',
    name: 'auth-relay saml2',
    address: address2
  });
  await expect(frame.locator('#saml-address')).toHaveValue(address2, {
    timeout: 15000
  });
  await frame.locator('#saml-answer').fill(SAML_FORM);
  await frame.locator('#saml-deliver').click();
  await expect(frame.locator('#saml-status-text')).toContainText(
    'Answer delivered',
    { timeout: 10000 }
  );
  await expect(frame.locator('#saml-delivered')).toBeVisible();
  const formWait = await relayWait(page, 'saml', second.token);
  expect(formWait.status).toBe(200);
  expect(formWait.body.answer).toBe(SAML_B64);
  expect(formWait.body.relay_state).toBe('RELAYMARK');
});

function cliEnv(home: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    XDG_STATE_HOME: path.join(home, '.state'),
    XDG_DATA_HOME: path.join(home, '.data'),
    AWS_CONFIG_FILE: path.join(home, '.aws', 'config'),
    JUPYTER_PORT: PORT
  };
  for (const name of [
    'JUPYTERHUB_API_TOKEN',
    'JPY_API_TOKEN',
    'JUPYTER_TOKEN',
    'JUPYTER_SERVER_URL',
    'JUPYTERHUB_SERVICE_PREFIX'
  ]) {
    delete env[name];
  }
  return env;
}

function runAuthCli(
  args: string[],
  home: string
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const child = spawn('jupyterlab-vault', args, { env: cliEnv(home) });
  return new Promise(resolve => {
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => child.kill('SIGKILL'), 30000);
    child.stdout.on('data', data => (stdout += data.toString()));
    child.stderr.on('data', data => (stderr += data.toString()));
    child.on('error', error => {
      clearTimeout(timer);
      resolve({
        code: null,
        stdout,
        stderr: `${stderr}spawn failed: ${error}`
      });
    });
    child.on('close', code => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
  });
}

test('ACC-SAML-517-SAML-OUTPUT - saml prints base64 by default and a JSON object with RelayState under --json', async ({
  page
}) => {
  await openLab(page);
  await openAuthView(page, 'saml');
  const frame = authFrame(page);
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'jlab-auth-cli-'));
  const address = 'https://idp.example.test/saml-cli';
  const first = runAuthCli(['auth', 'relay', 'saml', address], home);
  await expect(frame.locator('#saml-address')).toHaveValue(address, {
    timeout: 25000
  });
  await frame.locator('#saml-answer').fill(SAML_B64);
  await frame.locator('#saml-deliver').click();
  const plain = await first;
  expect(plain.code, plain.stderr).toBe(0);
  expect(plain.stdout.trim()).toBe(SAML_B64);
  const address2 = 'https://idp.example.test/saml-cli-json';
  const second = runAuthCli(
    ['auth', 'relay', 'saml', address2, '--json'],
    home
  );
  await expect(frame.locator('#saml-address')).toHaveValue(address2, {
    timeout: 25000
  });
  await frame.locator('#saml-answer').fill(SAML_FORM);
  await frame.locator('#saml-deliver').click();
  const json = await second;
  expect(json.code, json.stderr).toBe(0);
  expect(JSON.parse(json.stdout)).toEqual({
    SAMLResponse: SAML_B64,
    RelayState: 'RELAYMARK'
  });
});

test('ACC-OAUTH-527-OAUTH-BOOKMARKLET - Sign-in to lab on an unreachable localhost callback sends the address to the auth route', async ({
  page,
  context
}) => {
  const answers: { url: string; data: string }[] = [];
  const no8765: string[] = [];
  context.on('request', req => {
    if (req.url().includes('8765')) {
      no8765.push(req.url());
    }
    if (req.url().endsWith('/auth/relay-answer')) {
      answers.push({ url: req.url(), data: req.postData() ?? '' });
    }
  });
  const port = await freePort();
  const callback = `http://127.0.0.1:${port}/callback`;
  const callbackUrl = `${callback}?code=CODEONE&state=STATEONE`;
  const address = `https://idp.example.test/authorize?redirect_uri=${encodeURIComponent(
    callback
  )}&state=STATEONE`;
  await context.route(/^https:\/\/idp\.example\.test\/authorize/, route =>
    route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: `<!doctype html><html><body><h1>Mock IdP</h1><a id="to-callback" href="${callbackUrl.replace(
        /&/g,
        '&amp;'
      )}">Continue</a></body></html>`
    })
  );
  await context.route(
    new RegExp(`^http://127\\.0\\.0\\.1:${port}/callback`),
    route =>
      route.fulfill({
        status: 200,
        contentType: 'text/html',
        body: '<!doctype html><html><head><title>This site can not be reached</title></head><body><h1>This site can not be reached</h1></body></html>'
      })
  );
  await openLab(page);
  await openAuthView(page, 'oauth');
  const frame = authFrame(page);
  const bmHref = await frame.locator('#oauth-bm').getAttribute('href');
  expect(bmHref ?? '').toMatch(/^javascript:/);
  await startRelay(page, 'oauth', {
    mode: 'oauth',
    name: 'auth-relay oauth',
    address
  });
  await expect(frame.locator('#oauth-address')).toHaveValue(address, {
    timeout: 15000
  });
  const popupPromise = context.waitForEvent('page');
  await frame.locator('#oauth-sign-in').click();
  const popup = await popupPromise;
  await popup.waitForURL(/idp\.example\.test\/authorize/, { timeout: 15000 });
  await popup.locator('#to-callback').click();
  await popup.waitForURL(
    new RegExp(`^http://127\\.0\\.0\\.1:${port}/callback`),
    { timeout: 15000 }
  );
  await popup.waitForLoadState('domcontentloaded');
  await injectAndClickBookmarklet(popup, bmHref ?? '');
  await expect.poll(() => answers.length, { timeout: 15000 }).toBe(1);
  expect(answers[0].url).toMatch(
    /\/jupyterlab-vault-extension\/auth\/relay-answer$/
  );
  const data = JSON.parse(answers[0].data);
  expect(data.view).toBe('oauth');
  const got = new URL(data.text);
  expect(got.origin).toBe(`http://127.0.0.1:${port}`);
  expect(got.pathname).toBe('/callback');
  expect(got.searchParams.get('code')).toBe('CODEONE');
  expect(got.searchParams.get('state')).toBe('STATEONE');
  await expect(frame.locator('#oauth-status-text')).toContainText(
    'Answer delivered',
    { timeout: 10000 }
  );
  await expect(frame.locator('#oauth-delivered')).toBeVisible();
  expect(no8765).toEqual([]);
});

test('ACC-AWS-506-AWS-CONFIG - CONFIG saves group, region and vault category edits, renames inline and removes after a double click while keeping config', async ({
  page,
  context
}) => {
  await openLab(page);
  await openAuthView(page, 'aws');
  const frame = authFrame(page);
  await frame.locator('#nav-config').click();
  await expect(frame.locator('#view-config')).toBeVisible();
  const row = frame.locator('.al-cfg-row[data-cfg-row="portal-bare"]');
  await row.locator('.al-cfg-head').click();
  await expect(row.locator('#cfg-group-portal-bare')).toBeVisible();
  await row.locator('#cfg-group-portal-bare').fill('Renovated');
  await row.locator('#cfg-group-portal-bare').press('Escape');
  await row.locator('#cfg-region-portal-bare').fill('eu-west-1');
  await row.locator('#cfg-region-portal-bare').press('Escape');
  await row.locator('#cfg-category-portal-bare').fill('AuthSecrets');
  await row.locator('#cfg-category-portal-bare').press('Escape');
  await row.locator('[data-save="portal-bare"]').click();
  await expect
    .poll(
      async () => {
        const profiles = await getJson(page, 'profiles');
        const p = profiles.find((x: any) => x.name === 'portal-bare');
        return p ? [p.group, p.region, p.vault_category].join('|') : '';
      },
      { timeout: 15000 }
    )
    .toBe('Renovated|eu-west-1|AuthSecrets');
  const savedState = JSON.parse(fs.readFileSync(AUTH_STATE, 'utf8'));
  expect(savedState['portal-bare'].group).toBe('Renovated');
  expect(savedState['portal-bare'].vault_category).toBe('AuthSecrets');
  expect(fs.readFileSync(AUTH_CONFIG, 'utf8')).toMatch(
    /\[profile portal-bare\][\s\S]*?region = eu-west-1/
  );

  await row.locator('[data-rename="portal-bare"]').click();
  const renameInput = row.locator('.al-cfg-rename-input');
  await expect(renameInput).toBeVisible();
  await renameInput.fill('portal-renamed');
  await row.locator('[data-rename-confirm="portal-bare"]').click();
  await expect
    .poll(
      async () => {
        const profiles = await getJson(page, 'profiles');
        return profiles.map((p: any) => p.name);
      },
      { timeout: 15000 }
    )
    .toEqual(['portal-cached', 'portal-renamed', 'saml-one', 'static-one']);
  expect(fs.readFileSync(AUTH_CONFIG, 'utf8')).toContain(
    '[profile portal-renamed]'
  );
  const renamedState = JSON.parse(fs.readFileSync(AUTH_STATE, 'utf8'));
  expect(renamedState['portal-renamed'].group).toBe('Renovated');
  expect(renamedState['portal-bare']).toBeUndefined();

  const renamed = frame.locator('.al-cfg-row[data-cfg-row="portal-renamed"]');
  await renamed.locator('.al-cfg-head').click();
  await expect(renamed.locator('[data-remove="portal-renamed"]')).toBeVisible();
  const removeRequests: string[] = [];
  const onRequest = (req: any) => {
    if (req.url().endsWith('/auth/remove')) {
      removeRequests.push(req.postData() ?? '');
    }
  };
  context.on('request', onRequest);
  const removeButton = renamed.locator('[data-remove="portal-renamed"]');
  await removeButton.click();
  await expect(removeButton).toHaveText('Confirm remove');
  await page.waitForTimeout(5000);
  expect(removeRequests).toEqual([]);
  const stillThere = await getJson(page, 'profiles');
  expect(stillThere.some((p: any) => p.name === 'portal-renamed')).toBe(true);
  await expect(removeButton).toHaveText('Remove');
  await removeButton.click();
  await removeButton.click();
  await expect.poll(() => removeRequests.length, { timeout: 15000 }).toBe(1);
  await expect
    .poll(
      async () => {
        const profiles = await getJson(page, 'profiles');
        return profiles.some((p: any) => p.name === 'portal-renamed');
      },
      { timeout: 15000 }
    )
    .toBe(false);
  expect(fs.readFileSync(AUTH_CONFIG, 'utf8')).toContain(
    '[profile portal-renamed]'
  );
  const finalState = JSON.parse(fs.readFileSync(AUTH_STATE, 'utf8'));
  expect(finalState['portal-renamed'].excluded).toBe(true);
});
