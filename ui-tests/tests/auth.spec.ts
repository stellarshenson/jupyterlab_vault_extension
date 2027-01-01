import { expect, test } from './galata';
import { spawn } from 'child_process';
import * as fs from 'fs';
import * as http from 'http';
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
  process.env.JUPYTER_TEST_SCRATCH as string,
  '.tmp-passkey-state',
  'auth-home'
);
const AUTH_DATA = path.join(AUTH_HOME, '.cache', 'aws-authentication');
const AUTH_CONFIG = path.join(AUTH_HOME, '.aws', 'config');
const AUTH_STATE = path.join(AUTH_DATA, 'aws-login-bridge-state.json');
const AUTH_CACHE = path.join(AUTH_DATA, 'cache.json');
const VAULT_DIR = path.resolve(
  process.env.JUPYTER_TEST_SCRATCH as string,
  '.tmp-passkey-vault'
);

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

function isPort8765(raw: string): boolean {
  try {
    return new URL(raw).port === '8765';
  } catch {
    return false;
  }
}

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
  // The bridge reads this file only at server start-up: writing it again does not
  // give back a token that a rename or a removal dropped (see mockCachedToken).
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
  selectors: string[],
  dot = false
): Promise<{ sel: string; missing: boolean; ratio: number }[]> {
  return frame.locator('html').evaluate(
    (_el: HTMLElement, { selectors, dot }: any) => {
      const canvas = document.createElement('canvas');
      canvas.width = canvas.height = 1;
      const ctx = canvas.getContext('2d')!;
      // The colour that the layers draw over each other, the lowest first.
      const drawn = (layers: string[]): number[] => {
        for (const color of ['white', ...layers]) {
          ctx.fillStyle = color;
          ctx.fillRect(0, 0, 1, 1);
        }
        return Array.from(ctx.getImageData(0, 0, 1, 1).data).slice(0, 3);
      };
      const lum = ([r, g, b]: number[]): number => {
        const f = (v: number) => {
          v /= 255;
          return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
        };
        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
      };
      const backgrounds = (el: Element | null): string[] =>
        el
          ? [
              ...backgrounds(el.parentElement),
              getComputedStyle(el).backgroundColor
            ]
          : [];
      return selectors.map((sel: string) => {
        const el = document.querySelector(sel) as HTMLElement | null;
        if (!el) {
          return { sel, missing: true, ratio: 0 };
        }
        const own = getComputedStyle(el);
        const under = backgrounds(dot ? el.parentElement : el);
        const l1 = lum(drawn(under));
        const l2 = lum(
          drawn([...under, dot ? own.backgroundColor : own.color])
        );
        const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
        return { sel, missing: false, ratio };
      });
    },
    { selectors, dot }
  );
}

/** At least 4.5 to 1 for the text of each element, 3 to 1 for a status dot. */
async function expectContrast(
  frame: any,
  selectors: string[],
  dot = false
): Promise<void> {
  const rows = await contrastRatios(frame, selectors, dot);
  for (const row of rows) {
    expect(row.missing, row.sel).toBe(false);
    expect(row.ratio, row.sel).toBeGreaterThanOrEqual(dot ? 3 : 4.5);
  }
}

async function expectContrastInBothThemes(
  page: any,
  frame: any,
  selectors: string[],
  dot = false
): Promise<void> {
  for (const theme of ['light', 'dark']) {
    await (theme === 'light'
      ? page.theme.setLightTheme()
      : page.theme.setDarkTheme());
    await expect
      .poll(async () => {
        const { parent, child } = await tokensOf(page, frame);
        return child.theme === theme && child.layout1 === parent.layout1;
      })
      .toBe(true);
    await expectContrast(frame, selectors, dot);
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

test('ACC-AUTHUI-554-SIDEBAR-SCROLL - the AWS sidebar account list scrolls on its own while the bridge rows and CONFIG footer stay visible', async ({
  page
}) => {
  await openLab(page);
  const frame = authFrame(page);
  await openAuthView(page, 'aws');
  const fit = await frame.locator('#groups').evaluate((el: HTMLElement) => ({
    scrollHeight: el.scrollHeight,
    clientHeight: el.clientHeight
  }));
  expect(fit.scrollHeight).toBeLessThanOrEqual(fit.clientHeight + 1);
  await expect(frame.locator('#nav-config')).toBeVisible();

  const manyConfig = Array.from(
    { length: 30 },
    (_, i) =>
      `[profile many-${i + 1}]
region = eu-north-1
portal_account_id = 100000000004
portal_role_name = AWSAdministratorAccess
portal_start_url = https://many.portal.eu-north-1.app.aws/start/${i + 1}
`
  ).join('\n');
  fs.appendFileSync(AUTH_CONFIG, '\n' + manyConfig);
  const seededState = JSON.parse(fs.readFileSync(AUTH_STATE, 'utf8'));
  for (let i = 1; i <= 30; i++) {
    seededState[`many-${i}`] = {
      token: false,
      group: 'Many',
      method: 'portal-token',
      cache_token: false
    };
  }
  fs.writeFileSync(AUTH_STATE, JSON.stringify(seededState, null, 2) + '\n');

  // Switch view and back so the iframe reloads the appended profiles from disk.
  await openAuthView(page, 'chooser');
  await openAuthView(page, 'aws');
  await expect(
    frame.locator('.al-acct[data-profile="many-30"]')
  ).toBeAttached();
  const layout = await frame.locator('body').evaluate(() => {
    const rect = (id: string) => {
      const r = (
        document.getElementById(id) as HTMLElement
      ).getBoundingClientRect();
      return { top: r.top, bottom: r.bottom, left: r.left, right: r.right };
    };
    const groups = document.getElementById('groups') as HTMLElement;
    return {
      width: window.innerWidth,
      height: window.innerHeight,
      nav: ['nav-aws', 'nav-saml', 'nav-oauth', 'nav-config'].map(id => ({
        id,
        ...rect(id)
      })),
      scrollHeight: groups.scrollHeight,
      clientHeight: groups.clientHeight
    };
  });
  expect(layout.scrollHeight).toBeGreaterThan(layout.clientHeight);
  expect(
    layout.nav.filter(
      row =>
        row.top < 0 ||
        row.bottom > layout.height ||
        row.left < 0 ||
        row.right > layout.width
    )
  ).toEqual([]);

  await frame.locator('#groups').evaluate((el: HTMLElement) => {
    el.scrollTop = el.scrollHeight;
  });
  const scrolled = await frame.locator('body').evaluate(() => {
    const groups = document.getElementById('groups') as HTMLElement;
    const g = groups.getBoundingClientRect();
    const card = (
      document.querySelector('.al-acct[data-profile="many-30"]') as HTMLElement
    ).getBoundingClientRect();
    const cfg = (
      document.getElementById('nav-config') as HTMLElement
    ).getBoundingClientRect();
    return {
      scrollTop: groups.scrollTop,
      group: { top: g.top, bottom: g.bottom, left: g.left, right: g.right },
      card: {
        top: card.top,
        bottom: card.bottom,
        left: card.left,
        right: card.right
      },
      config: { top: cfg.top, bottom: cfg.bottom },
      height: window.innerHeight
    };
  });
  expect(scrolled.scrollTop).toBeGreaterThan(0);
  expect(scrolled.card.top).toBeGreaterThanOrEqual(scrolled.group.top - 1);
  expect(scrolled.card.bottom).toBeLessThanOrEqual(scrolled.group.bottom + 1);
  expect(scrolled.card.left).toBeGreaterThanOrEqual(scrolled.group.left - 1);
  expect(scrolled.card.right).toBeLessThanOrEqual(scrolled.group.right + 1);
  expect(scrolled.config.top).toBeGreaterThanOrEqual(0);
  expect(scrolled.config.bottom).toBeLessThanOrEqual(scrolled.height);
  await expect(frame.locator('.al-acct[data-profile="many-30"]')).toBeVisible();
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
    if (isPort8765(req.url())) {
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
    if (isPort8765(req.url())) {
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

test('ACC-AUTHUI-559-BOOKMARKLET-PORT - the 8765 port guard matches only the parsed URL port', async () => {
  expect(
    isPort8765(
      'http://localhost:51081/jupyterlab-microchat-extension/microchat/config?1798468887657'
    )
  ).toBe(false);
  expect(isPort8765('https://example.test/8765')).toBe(false);
  expect(isPort8765('http://127.0.0.1:18765/x')).toBe(false);
  expect(isPort8765('not a url')).toBe(false);
  expect(isPort8765('http://127.0.0.1:8765/x')).toBe(true);
  expect(isPort8765('http://localhost:8765')).toBe(true);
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
    if (isPort8765(req.url())) {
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

test('ACC-AUTHUI-546-CFG-MODAL - Add configuration is a modal with Cancel, Escape, backdrop and Help while labels and chips follow the method', async ({
  page,
  context
}) => {
  await openLab(page);
  fs.appendFileSync(
    AUTH_CONFIG,
    `\n[profile saml-azlogin-one]
region = eu-north-1
azure_tenant_id = 11111111-2222-3333-4444-555555555555
azure_app_id_uri = api://app
azure_default_username = user@example.com
azure_vault_service = azure/example
azure_default_role_arn = arn:aws:iam::100000000004:role/AWSAdministratorAccess
`
  );
  const seededState = JSON.parse(fs.readFileSync(AUTH_STATE, 'utf8'));
  seededState['saml-azlogin-one'] = {
    method: 'saml-azlogin',
    group: 'Dev',
    expires: '2099-01-01T00:00:00+00:00',
    issued: '2026-01-01T00:00:00+00:00'
  };
  fs.writeFileSync(AUTH_STATE, JSON.stringify(seededState, null, 2) + '\n');

  await openAuthView(page, 'aws');
  const frame = authFrame(page);
  await expect(
    frame.locator('.al-acct[data-profile="saml-azlogin-one"] .al-acct-foot')
  ).toContainText('Azure SAML');
  await expect(
    frame.locator('.al-acct[data-profile="saml-azlogin-one"] .al-acct-foot')
  ).not.toContainText('azlogin');
  await expect(
    frame.locator('.al-acct[data-profile="saml-one"] .al-acct-foot')
  ).toContainText('Azure SAML');

  await frame.locator('#nav-config').click();
  await expect(frame.locator('#view-config')).toBeVisible();
  await expect(
    frame.locator('.al-cfg-row[data-cfg-row="saml-azlogin-one"] .al-cfg-chip')
  ).toHaveText('READY');
  await expect(
    frame.locator('.al-cfg-row[data-cfg-row="saml-one"] .al-cfg-chip')
  ).toHaveText('UNCONFIGURED');

  await frame.locator('#cfg-add-toggle').click();
  const dialog = frame.locator('#cfg-add');
  await expect(dialog).toBeVisible();
  await expect(dialog).toHaveAttribute('role', 'dialog');
  await expect(dialog).toHaveAttribute('aria-modal', 'true');
  await expect(frame.locator('#cfg-add-title')).toHaveText('Add configuration');
  const backdrop = await frame.locator('#cfg-add-layer').evaluate((el: any) => {
    const r = el.getBoundingClientRect();
    return {
      top: r.top,
      left: r.left,
      right: r.right,
      bottom: r.bottom,
      width: document.documentElement.clientWidth,
      height: document.documentElement.clientHeight
    };
  });
  expect(backdrop.top).toBeLessThanOrEqual(0);
  expect(backdrop.left).toBeLessThanOrEqual(0);
  expect(backdrop.right).toBeGreaterThanOrEqual(backdrop.width);
  expect(backdrop.bottom).toBeGreaterThanOrEqual(backdrop.height);
  await expect(frame.locator('#cfg-add-profile')).toBeFocused();
  await frame.locator('#cfg-add-profile').press('Shift+Tab');
  await expect(frame.locator('#cfg-add-submit')).toBeFocused();
  await frame.locator('#cfg-add-submit').press('Tab');
  await expect(frame.locator('#cfg-add-profile')).toBeFocused();

  await expect(frame.locator('#cfg-add-help')).toHaveCount(0);
  const samlHelp: [string, string, string][] = [
    ['azure-tenant', 'Azure tenant id', 'cfg-add-azure-tenant'],
    ['azure-app', 'Azure app id URI', 'cfg-add-azure-app'],
    ['azure-vault', 'Azure vault service', 'cfg-add-azure-vault'],
    ['azure-role', 'Default role ARN', 'cfg-add-azure-role']
  ];
  for (const [key, label, forId] of samlHelp) {
    const link = frame.locator(`.al-help-link[data-help="${key}"]`);
    await expect(link).toBeVisible();
    await expect(link).toHaveText('help');
    await expect(link).toHaveAttribute('type', 'button');
    await expect(link).toHaveAttribute('class', 'al-help-link');
    await expect(link).toHaveAttribute('title', `help: where to get ${label}`);
    await expect(link).toHaveAttribute(
      'aria-label',
      `help: where to get ${label}`
    );
    const row = frame.locator('.al-add-label').filter({ has: link });
    await expect(row).toHaveCount(1);
    await expect(row.locator(`label[for="${forId}"]`)).toHaveText(label);
  }
  await expect(dialog.locator('.al-help-link')).toHaveCount(4);
  const samlNoHelp: [string, string][] = [
    ['profile', 'cfg-add-profile'],
    ['method', 'cfg-add-method'],
    ['group', 'cfg-add-group'],
    ['category', 'cfg-add-category'],
    ['azure-username', 'cfg-add-azure-user'],
    ['azure-region', 'cfg-add-saml-region']
  ];
  for (const [key, forId] of samlNoHelp) {
    await expect(
      frame.locator(`.al-help-link[data-help="${key}"]`)
    ).toHaveCount(0);
    await expect(frame.locator(`label[for="${forId}"]`)).toHaveCount(1);
  }
  // Duration hours and Remember me are gone from the form and the help dialog.
  await expect(dialog).not.toContainText('Duration hours');
  await expect(dialog).not.toContainText('Remember me');
  for (const forId of ['cfg-add-azure-duration', 'cfg-add-azure-remember']) {
    await expect(frame.locator(`label[for="${forId}"]`)).toHaveCount(0);
    await expect(frame.locator(`#${forId}`)).toHaveCount(0);
  }
  for (const key of ['azure-duration', 'azure-remember']) {
    await expect(
      frame.locator(`.al-help-link[data-help="${key}"]`)
    ).toHaveCount(0);
    await expect(frame.locator(`#help-${key}`)).toHaveCount(0);
  }

  await frame.locator('#cfg-add-profile').fill('acme-test-profile');
  const roleLink = frame.locator('.al-help-link[data-help="azure-role"]');
  await roleLink.click();
  const help = frame.locator('#cfg-add-help-dialog');
  const helpLayer = frame.locator('#cfg-add-help-layer');
  const roleEntry = frame.locator('#help-azure-role');
  await expect(helpLayer).toBeVisible();
  await expect(help).toBeVisible();
  await expect(help).toHaveAttribute('role', 'dialog');
  await expect(help).toContainText('Where to get the values');
  await expect(
    frame.locator('.al-cfg-help-body [data-help-entry]')
  ).toHaveCount(16);
  await expect(help).not.toContainText('Duration hours');
  await expect(help).not.toContainText('Remember me');
  await expect(help).not.toContainText('Duration / Remember / Region');
  await expect(help).not.toContainText('12 / true');
  await expect(roleEntry).toHaveClass(/is-target/);
  await expect(roleEntry).toHaveAttribute('data-help-entry', 'azure-role');
  await expect(roleEntry).toBeFocused();
  await expect(frame.locator('.al-cfg-help-body .is-target')).toHaveCount(1);
  const roleInView = await roleEntry.evaluate((el: any) => {
    const body = el.closest('.al-cfg-help-body');
    if (!body) return false;
    const entry = el.getBoundingClientRect();
    const box = body.getBoundingClientRect();
    return entry.top >= box.top - 1 && entry.bottom <= box.bottom + 1;
  });
  expect(roleInView).toBe(true);
  for (const origin of [
    'Microsoft Entra ID',
    'Tenant ID',
    'Application ID URI',
    'Enterprise applications',
    'aws configure get azure_tenant_id',
    'aws configure get azure_app_id_uri',
    'aws configure get azure_default_role_arn',
    'jupyterlab-vault vault add',
    'portal_account_id',
    'portal_role_name',
    'portal_start_url'
  ]) {
    await expect(help).toContainText(origin);
  }
  for (const example of [
    'acme-dev-readonly',
    '11111111-2222-3333-4444-555555555555',
    'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
    'user@example.com',
    'azure/example',
    'arn:aws:iam::100000000003:role/AdministratorAccess',
    'eu-north-1'
  ]) {
    await expect(help).toContainText(example);
  }
  await roleEntry.press('Escape');
  await expect(helpLayer).toBeHidden();
  await expect(dialog).toBeVisible();
  await expect(frame.locator('#cfg-add-profile')).toHaveValue(
    'acme-test-profile'
  );
  await expect(roleLink).toBeFocused();

  const tenantLink = frame.locator('.al-help-link[data-help="azure-tenant"]');
  await tenantLink.click();
  const tenantEntry = frame.locator('#help-azure-tenant');
  await expect(helpLayer).toBeVisible();
  await expect(tenantEntry).toHaveClass(/is-target/);
  await expect(roleEntry).not.toHaveClass(/is-target/);
  await expect(frame.locator('.al-cfg-help-body .is-target')).toHaveCount(1);
  await expect(tenantEntry).toBeFocused();
  await frame.locator('#cfg-add-help-close').click();
  await expect(helpLayer).toBeHidden();
  await expect(dialog).toBeVisible();
  await expect(frame.locator('#cfg-add-profile')).toHaveValue(
    'acme-test-profile'
  );
  await expect(tenantLink).toBeFocused();

  const vaultLink = frame.locator('.al-help-link[data-help="azure-vault"]');
  await vaultLink.click();
  await expect(helpLayer).toBeVisible();
  await expect(frame.locator('#help-azure-vault')).toHaveClass(/is-target/);
  await expect(frame.locator('#help-azure-region')).toHaveCount(1);
  await helpLayer.click({ position: { x: 4, y: 4 } });
  await expect(helpLayer).toBeHidden();
  await expect(dialog).toBeVisible();
  await expect(frame.locator('#cfg-add-profile')).toHaveValue(
    'acme-test-profile'
  );
  await expect(vaultLink).toBeFocused();

  // Access portal keeps help links only on Portal account id, Portal role name
  // and Portal start URL; Region has none.
  await frame.locator('#cfg-add-method').click();
  await frame
    .locator('#cfg-add-method-list .al-combo-opt[data-value="portal-token"]')
    .click();
  await expect(frame.locator('#cfg-add-portal-account')).toBeVisible();
  await expect(dialog.locator('.al-help-link')).toHaveCount(3);
  for (const key of ['portal-account', 'portal-role', 'portal-start']) {
    const link = frame.locator(`.al-help-link[data-help="${key}"]`);
    await expect(link).toBeVisible();
    await expect(link).toHaveText('help');
  }
  await expect(
    frame.locator('.al-help-link[data-help="portal-region"]')
  ).toHaveCount(0);
  const portalRegionRow = frame.locator('.al-add-label').filter({
    has: frame.locator('label[for="cfg-add-portal-region"]')
  });
  await expect(portalRegionRow).toHaveCount(1);
  await expect(portalRegionRow.locator('.al-help-link')).toHaveCount(0);

  // Static key keeps only the Vault service help link; Region has none.
  await frame.locator('#cfg-add-method').click();
  await frame
    .locator('#cfg-add-method-list .al-combo-opt[data-value="static-vault"]')
    .click();
  await expect(frame.locator('#cfg-add-static-service')).toBeVisible();
  await expect(dialog.locator('.al-help-link')).toHaveCount(1);
  await expect(
    frame.locator('.al-help-link[data-help="static-service"]')
  ).toHaveText('help');
  await expect(
    frame.locator('.al-help-link[data-help="static-region"]')
  ).toHaveCount(0);
  const staticRegionRow = frame.locator('.al-add-label').filter({
    has: frame.locator('label[for="cfg-add-static-region"]')
  });
  await expect(staticRegionRow).toHaveCount(1);
  await expect(staticRegionRow.locator('.al-help-link')).toHaveCount(0);

  // Back to Azure SAML for the remaining checks.
  await frame.locator('#cfg-add-method').click();
  await frame
    .locator('#cfg-add-method-list .al-combo-opt[data-value="saml-passkey"]')
    .click();
  await expect(dialog.locator('.al-help-link')).toHaveCount(4);

  const configureRequests: string[] = [];
  const onRequest = (req: any) => {
    if (req.url().endsWith('/auth/configure')) {
      configureRequests.push(req.postData() ?? '');
    }
  };
  context.on('request', onRequest);
  await frame.locator('#cfg-add-cancel').click();
  await expect(frame.locator('#cfg-add-layer')).toBeHidden();
  await expect(frame.locator('#cfg-add-toggle')).toBeFocused();
  await page.waitForTimeout(500);
  expect(configureRequests).toEqual([]);
  const afterCancel = await getJson(page, 'profiles');
  expect(afterCancel.some((p: any) => p.name === 'acme-test-profile')).toBe(
    false
  );

  await frame.locator('#cfg-add-toggle').click();
  await expect(dialog).toBeVisible();
  await expect(frame.locator('#cfg-add-profile')).toHaveValue('');
  await expect(frame.locator('#cfg-add-group')).toHaveValue('');
  await expect(frame.locator('#cfg-add-method')).toHaveValue(
    'Azure SAML · passkey (bridge)'
  );
  await frame.locator('#cfg-add-profile').press('Escape');
  await expect(frame.locator('#cfg-add-layer')).toBeHidden();
  await expect(frame.locator('#cfg-add-toggle')).toBeFocused();

  await frame.locator('#cfg-add-toggle').click();
  await expect(frame.locator('#cfg-add-layer')).toBeVisible();
  await frame.locator('#cfg-add-layer').click({ position: { x: 4, y: 4 } });
  await expect(frame.locator('#cfg-add-layer')).toBeHidden();
  await expect(frame.locator('#cfg-add-toggle')).toBeFocused();
  expect(configureRequests).toEqual([]);

  // Add with an empty Group shows the server error inside the modal and keeps
  // the draft and the modal open.
  await frame.locator('#cfg-add-toggle').click();
  await expect(dialog).toBeVisible();
  await expect(frame.locator('#cfg-add-profile')).toBeFocused();
  await frame.locator('#cfg-add-profile').fill('modal-add');
  await frame
    .locator('#cfg-add-azure-tenant')
    .fill('11111111-2222-3333-4444-555555555555');
  await frame
    .locator('#cfg-add-azure-app')
    .fill('aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee');
  await frame
    .locator('#cfg-add-azure-role')
    .fill('arn:aws:iam::100000000003:role/AdministratorAccess');
  await frame.locator('#cfg-add-saml-region').fill('eu-north-1');
  await expect(frame.locator('#cfg-add-group')).toHaveValue('');
  await frame.locator('#cfg-add-submit').click();
  const addError = dialog.locator('#cfg-add-error');
  await expect(addError).toBeVisible();
  await expect(addError).toContainText(
    'Configuration not added: group is required'
  );
  await expect(dialog).toBeVisible();
  await expect(frame.locator('#cfg-add-layer')).toBeVisible();
  await expect(frame.locator('#cfg-add-profile')).toHaveValue('modal-add');
  await expect(frame.locator('#cfg-add-group')).toHaveValue('');
  await expect(frame.locator('#cfg-add-azure-tenant')).toHaveValue(
    '11111111-2222-3333-4444-555555555555'
  );
  await expect(frame.locator('#cfg-add-azure-app')).toHaveValue(
    'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
  );
  await expect(frame.locator('#cfg-add-azure-role')).toHaveValue(
    'arn:aws:iam::100000000003:role/AdministratorAccess'
  );
  await expect(frame.locator('#cfg-add-saml-region')).toHaveValue('eu-north-1');

  // Filling Group and clicking Add succeeds: the modal hides and clears the
  // body scroll lock, the new profile appears, and focus stays on the toggle.
  await frame.locator('#cfg-add-group').fill('Demo');
  await frame.locator('#cfg-add-submit').click();
  await expect(frame.locator('#cfg-add-layer')).toBeHidden();
  await expect(dialog).toBeHidden();
  const modalOpen = await frame
    .locator('body')
    .evaluate((el: any) => el.classList.contains('al-modal-open'));
  expect(modalOpen).toBe(false);
  const newRow = frame.locator('.al-cfg-row[data-cfg-row="modal-add"]');
  await expect(newRow).toBeVisible();
  await expect(
    frame.locator('.al-acct[data-profile="modal-add"]')
  ).toBeVisible();
  await expect(frame.locator('#cfg-add-toggle')).toBeFocused();
  const focusedTag = await frame.locator('body').evaluate(() => {
    const active = document.activeElement as HTMLElement | null;
    return active ? active.id || active.tagName : '';
  });
  expect(focusedTag).toBe('cfg-add-toggle');

  // Escape closes the open profile combobox list but keeps the modal visible.
  await frame.locator('#cfg-add-toggle').click();
  await expect(dialog).toBeVisible();
  const profileInput = frame.locator('#cfg-add-profile');
  await expect(profileInput).toBeFocused();
  await profileInput.press('ArrowDown');
  const profileList = frame.locator('#cfg-add-profile-list');
  await expect(profileList).toBeVisible();
  await expect(profileInput).toHaveAttribute('aria-expanded', 'true');
  await profileInput.press('Escape');
  await expect(profileList).toBeHidden();
  await expect(profileInput).toHaveAttribute('aria-expanded', 'false');
  await expect(dialog).toBeVisible();
  await expect(frame.locator('#cfg-add-layer')).toBeVisible();
});

const IDP_CALLBACK = 'http://127.0.0.1:9/callback';
const IDP_ADDRESS = `https://idp.example.test/authorize?redirect_uri=${encodeURIComponent(
  IDP_CALLBACK
)}&state=STATEONE`;
const RELAYS = {
  saml: {
    address: 'https://idp.example.test/saml',
    answer: SAML_B64
  },
  oauth: {
    address: IDP_ADDRESS,
    answer: `${IDP_CALLBACK}?code=CODEONE&state=STATEONE`
  }
} as const;
const RELAY_READY =
  'Ready. Sign in at idp.example.test, then send the answer as described below. Keep this page open.';
const RELAY_WAITING =
  'Waiting for the sign-in at idp.example.test. Then send the answer as described below. Keep this page open.';

/** The sign-in pages of the three bridges as empty mock pages. */
async function mockSignInPages(context: any): Promise<void> {
  await context.route(
    /^https:\/\/(idp\.example\.test|acct\.portal\.eu-north-1\.app\.aws|login\.microsoftonline\.com)\//,
    (route: any) =>
      route.fulfill({
        status: 200,
        contentType: 'text/html',
        body: `<!doctype html><html><body><script>document.cookie='x-amz-sso_authn=SYNTHETIC-PORTAL-TOKEN; path=/'</script><h1>Mock sign-in</h1></body></html>`
      })
  );
}

/** Records the posts to one AWS sign-in route and answers them for profile. */
async function mockAwsSignIn(
  context: any,
  route: 'portal' | 'saml',
  profile: string
): Promise<any[]> {
  const posts: any[] = [];
  await context.route(
    `**/jupyterlab-vault-extension/auth/${route}`,
    async (r: any) => {
      posts.push(r.request().postDataJSON());
      await r.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          profile,
          role: 'AWSAdministratorAccess',
          expires: '2099-01-01T00:00:00+00:00'
        })
      });
    }
  );
  return posts;
}

/** Adds saml-two, a second profile like saml-one, and the given state entries. */
function seedSamlTwo(state: Record<string, object> = {}): void {
  fs.writeFileSync(
    AUTH_CONFIG,
    SEED_CONFIG +
      SEED_CONFIG.slice(
        SEED_CONFIG.indexOf('[profile saml-one]'),
        SEED_CONFIG.indexOf('[profile static-one]')
      ).replace('saml-one', 'saml-two')
  );
  fs.writeFileSync(
    AUTH_STATE,
    JSON.stringify({
      ...SEED_STATE,
      'saml-two': SEED_STATE['saml-one'],
      ...state
    })
  );
}

/** Stops the page clock: from here only fastForward() moves the page's timers. */
async function stopClock(context: any): Promise<void> {
  await context.clock.install();
  await context.clock.pauseAt(Date.now() + 60000);
}

/** Gives the page portal-cached with a cached token, also after a test that renamed or removed it on this server. */
async function mockCachedToken(context: any): Promise<void> {
  await context.route(
    '**/jupyterlab-vault-extension/auth/profiles',
    async (r: any) => {
      const response = await r.fetch();
      const profiles = await response.json();
      profiles.find((p: any) => p.name === 'portal-cached').token_cached = true;
      await r.fulfill({ response, json: profiles });
    }
  );
}

/** Until the next openAuthView(), which loads the page again. */
async function blockPopups(frame: any): Promise<void> {
  await frame.locator('body').evaluate(() => {
    window.open = () => null;
  });
}

async function openAwsProfile(page: any, profile: string): Promise<any> {
  await openAuthView(page, 'aws');
  const frame = authFrame(page);
  await frame.locator(`.al-acct[data-profile="${profile}"]`).click();
  await expect(frame.locator('.al-acct-title')).toHaveText(profile);
  return frame;
}

async function openRelay(page: any, view: 'saml' | 'oauth'): Promise<any> {
  await openAuthView(page, view);
  const { address } = RELAYS[view];
  const session = await startRelay(page, view, {
    mode: view,
    name: `auth-relay ${view}`,
    address
  });
  const frame = authFrame(page);
  await expect(frame.locator(`#${view}-address`)).toHaveValue(address, {
    timeout: 15000
  });
  await expect(frame.locator(`#${view}-status-text`)).toHaveText(RELAY_READY);
  return { frame, session };
}

/** Clicks a control that opens the sign-in page and returns when that page is open. */
async function clickOpensPage(context: any, control: any): Promise<any> {
  const popup = context.waitForEvent('page');
  await control.click();
  return popup;
}

/** Moves the tab of an AWS SAML sign-in to the page Select a role; page.goto() would drop window.opener. */
async function openRolePage(context: any, popup: any): Promise<void> {
  await context.route('https://signin.aws.amazon.com/saml', (route: any) =>
    route.fulfill({
      status: 200,
      contentType: 'text/html',
      body: `<!doctype html><html><body><input name="SAMLResponse" value="${SAML_B64}"></body></html>`
    })
  );
  await popup.waitForURL(/login\.microsoftonline/);
  await popup.evaluate(() =>
    location.assign('https://signin.aws.amazon.com/saml')
  );
  await popup.waitForURL(/signin\.aws/);
}

/** Holds the requests to an auth route; the returned function answers them and returns when the page has the answer. */
async function holdAnswer(
  context: any,
  frame: any,
  route: string,
  status: number,
  body: object
): Promise<() => Promise<void>> {
  let release: () => void = () => undefined;
  const held = new Promise<void>(resolve => (release = resolve));
  let answered: () => void = () => undefined;
  const sent = new Promise<void>(resolve => (answered = resolve));
  await context.route(
    `**/jupyterlab-vault-extension/auth/${route}`,
    async (r: any) => {
      await held;
      await r.fulfill({
        status,
        contentType: 'application/json',
        body: JSON.stringify(body)
      });
      answered();
    }
  );
  return async () => {
    release();
    await sent;
    // A later request of the page: its answer comes after the one above was drawn.
    await frame.locator('body').evaluate(async () => {
      await (await fetch('profiles', { cache: 'no-store' })).json();
    });
  };
}

for (const [profile, step] of [
  ['portal-cached', 'Waiting for the bookmark on the access portal page'],
  ['saml-one', 'Waiting for the bookmark on the AWS page Select a role']
]) {
  test(`ACC-AUTHUI-560-SIGNIN-ABANDON and ACC-AUTHUI-561-SIGNIN-WAITING - the AWS bridge waits 60 seconds for the sign-in of ${profile} and then shows the earlier status`, async ({
    page,
    context
  }) => {
    await mockSignInPages(context);
    await openLab(page);
    const frame = await openAwsProfile(page, profile);
    const badge = frame.locator('#badge');
    const detail = frame.locator('#detail');
    await expect(badge).toHaveText('Signed in');
    const before = (await detail.textContent()) ?? '';
    await stopClock(context);
    await clickOpensPage(context, frame.locator('#go'));
    await expect(badge).toHaveText('Signing in');
    await expect(badge).toHaveAttribute('data-status', 'busy');
    await expect(detail).toHaveText(step);
    await context.clock.fastForward(59000);
    await expect(badge).toHaveText('Signing in');
    await expect(detail).toHaveText(step);
    await context.clock.fastForward(1000);
    await expect(badge).toHaveText('Signed in');
    await expect(detail).toHaveText(before);
  });
}

for (const view of ['saml', 'oauth'] as const) {
  test(`ACC-AUTHUI-560-SIGNIN-ABANDON and ACC-AUTHUI-561-SIGNIN-WAITING - the Generic ${view} bridge waits 60 seconds, then shows the earlier status and still takes a late answer`, async ({
    page,
    context
  }) => {
    await mockSignInPages(context);
    await openLab(page);
    const { frame, session } = await openRelay(page, view);
    const text = frame.locator(`#${view}-status-text`);
    const line = frame.locator(`#${view}-status`);
    const summary = frame.locator(`#chooser-status-${view}`);
    await expect(summary).toHaveText(`auth-relay ${view} ready`);
    await stopClock(context);
    await clickOpensPage(context, frame.locator(`#${view}-sign-in`));
    await expect(text).toHaveText(RELAY_WAITING);
    await expect(line).toHaveClass(/is-busy/);
    await expect(summary).toHaveText(
      `auth-relay ${view} waits for the sign-in`
    );
    await context.clock.fastForward(59000);
    await expect(text).toHaveText(RELAY_WAITING);
    await context.clock.fastForward(1000);
    await expect(text).toHaveText(RELAY_READY);
    await expect(line).not.toHaveClass(/is-busy/);
    await expect(summary).toHaveText(`auth-relay ${view} ready`);

    await frame.locator(`#${view}-answer`).fill(RELAYS[view].answer);
    await frame.locator(`#${view}-deliver`).click();
    await expect(text).toHaveText(
      'Answer delivered. Continue in the terminal.'
    );
    const taken = await relayWait(page, view, session.token);
    expect(taken.body.answer).toBe(RELAYS[view].answer);
  });
}

test('ACC-AUTHUI-560-SIGNIN-ABANDON - the AWS bridge gives a portal token that arrives after 60 seconds to the profile that opened the sign-in', async ({
  page,
  context
}) => {
  await mockSignInPages(context);
  const posts = await mockAwsSignIn(context, 'portal', 'portal-cached');
  await openLab(page);
  // Two profiles with one start URL: only the opened sign-in tells them apart.
  const start_url = SEED_STATE['portal-cached'].start_url;
  fs.writeFileSync(
    AUTH_STATE,
    JSON.stringify({
      ...SEED_STATE,
      'portal-bare': { ...SEED_STATE['portal-bare'], start_url }
    })
  );
  const frame = await openAwsProfile(page, 'portal-cached');
  const bookmarklet = (await frame.locator('#pbm').getAttribute('href')) ?? '';
  await stopClock(context);
  const popup = await clickOpensPage(context, frame.locator('#go'));
  await popup.waitForURL(/acct\.portal/);
  await expect(frame.locator('#badge')).toHaveText('Signing in');
  await frame.locator('#nav-config').click();
  await expect(frame.locator('#view-config')).toBeVisible();
  await context.clock.fastForward(61000);
  await injectAndClickBookmarklet(popup, bookmarklet);
  await expect.poll(() => posts.length, { timeout: 15000 }).toBe(1);
  expect(posts[0].profile).toBe('portal-cached');
  await expect(frame.locator('#badge')).toHaveText('Signed in');
});

for (const [kind, opened, other, otherKind] of [
  ['portal', 'portal-cached', 'portal-bare', 'saml-one'],
  ['saml', 'saml-two', 'saml-one', 'portal-bare']
] as const) {
  test(`ACC-AUTHUI-560-SIGNIN-ABANDON - a ${kind} answer goes to the profile that opened the sign-in until another ${kind} profile is selected`, async ({
    page,
    context
  }) => {
    await mockSignInPages(context);
    const posts = await mockAwsSignIn(context, kind, opened);
    await openLab(page);
    // Two portal profiles with one start URL and two SAML profiles.
    const start_url = SEED_STATE['portal-cached'].start_url;
    seedSamlTwo({
      'portal-bare': { ...SEED_STATE['portal-bare'], start_url }
    });
    await stopClock(context);
    const row = (name: string) => `.al-acct[data-profile="${name}"]`;
    for (const [next, receiver] of [
      ['#nav-config', opened],
      [row(otherKind), opened],
      [row(other), other]
    ]) {
      const frame = await openAwsProfile(page, opened);
      const bookmarklet = await frame
        .locator(kind === 'saml' ? '#bm' : '#pbm')
        .getAttribute('href');
      const popup = await clickOpensPage(context, frame.locator('#go'));
      await expect(frame.locator('#badge')).toHaveText('Signing in');
      if (kind === 'saml') await openRolePage(context, popup);
      else await popup.waitForURL(/acct\.portal/);
      await frame.locator(next).click();
      await context.clock.fastForward(61000);
      posts.length = 0;
      await injectAndClickBookmarklet(popup, bookmarklet ?? '');
      await expect.poll(() => posts.length, { timeout: 15000 }).toBe(1);
      expect(posts[0].profile, `after a click on ${next}`).toBe(receiver);
    }
  });
}

test('ACC-AUTHUI-561-SIGNIN-WAITING - an answer ends the waiting status in the AWS, SAML and OAuth bridges', async ({
  page,
  context
}) => {
  await mockSignInPages(context);
  const posts = await mockAwsSignIn(context, 'portal', 'portal-cached');
  await openLab(page);
  let frame = await openAwsProfile(page, 'portal-cached');
  await clickOpensPage(context, frame.locator('#go'));
  await expect(frame.locator('#badge')).toHaveText('Signing in');
  await expectContrastInBothThemes(page, frame, [
    '#badge[data-status="busy"]',
    '.al-gist[data-status="busy"]'
  ]);
  await frame.locator('#paste-title').click();
  await frame.locator('#paste').fill('SYNTHETIC-CREDENTIALS');
  await frame.locator('#send').click();
  await expect.poll(() => posts.length).toBe(1);
  await expect(frame.locator('#badge')).toHaveText('Signed in');

  for (const view of ['saml', 'oauth'] as const) {
    ({ frame } = await openRelay(page, view));
    const text = frame.locator(`#${view}-status-text`);
    const line = frame.locator(`#${view}-status`);
    await clickOpensPage(context, frame.locator(`#${view}-sign-in`));
    await expect(text).toHaveText(RELAY_WAITING);
    await expectContrastInBothThemes(
      page,
      frame,
      [`#${view}-status.is-busy .relay-status-dot`],
      true
    );
    // A refused answer shows its refusal and not the busy look.
    await frame.locator(`#${view}-answer`).fill('nonsense');
    await frame.locator(`#${view}-deliver`).click();
    await expect(line).toHaveClass(/is-error/);
    await expect(line).not.toHaveClass(/is-busy/);
    await expect(text).not.toContainText('Waiting');
    await frame.locator(`#${view}-answer`).fill(RELAYS[view].answer);
    await frame.locator(`#${view}-deliver`).click();
    await expect(text).toHaveText(
      'Answer delivered. Continue in the terminal.'
    );
    await expect(line).not.toHaveClass(/is-busy/);
    await expect(frame.locator(`#chooser-status-${view}`)).not.toContainText(
      'waits'
    );
  }
});

test('ACC-AUTHUI-561-SIGNIN-WAITING - a blocked sign-in tab shows no waiting status and the AWS link Open sign-in page starts the wait', async ({
  page,
  context
}) => {
  await mockSignInPages(context);
  const posts = await mockAwsSignIn(context, 'portal', 'portal-cached');
  await openLab(page);
  let frame = await openAwsProfile(page, 'portal-cached');
  await blockPopups(frame);
  await frame.locator('#go').click();
  await expect(frame.locator('#go-link')).toBeVisible();
  await expect(frame.locator('#error')).toContainText(
    'The browser blocked the sign-in tab.'
  );
  const badge = frame.locator('#badge');
  await expect(badge).toHaveText('Signed in');

  for (const view of ['saml', 'oauth'] as const) {
    ({ frame } = await openRelay(page, view));
    await blockPopups(frame);
    await frame.locator(`#${view}-sign-in`).click();
    await expect(frame.locator(`#${view}-status-text`)).toHaveText(
      'The browser blocked the new tab. Allow pop-ups for this page and click Sign in again.'
    );
    await expect(frame.locator(`#${view}-status`)).not.toHaveClass(/is-busy/);
    await expect(frame.locator(`#chooser-status-${view}`)).toHaveText(
      `auth-relay ${view} ready`
    );
  }

  frame = await openAwsProfile(page, 'portal-cached');
  await blockPopups(frame);
  await frame.locator('#go').click();
  await expect(frame.locator('#go-link')).toBeVisible();
  await stopClock(context);
  await clickOpensPage(context, frame.locator('#go-link'));
  await expect(badge).toHaveText('Signing in');
  await expect(frame.locator('#error')).toBeHidden();
  await context.clock.fastForward(59000);
  await expect(badge).toHaveText('Signing in');
  await context.clock.fastForward(1000);
  await expect(badge).toHaveText('Signed in');
  // The clock stands still: only the answer can end this wait.
  const bookmarklet = (await frame.locator('#pbm').getAttribute('href')) ?? '';
  const popup = await clickOpensPage(context, frame.locator('#go-link'));
  await popup.waitForURL(/acct\.portal/);
  await expect(badge).toHaveText('Signing in');
  await injectAndClickBookmarklet(popup, bookmarklet);
  await expect.poll(() => posts.length, { timeout: 15000 }).toBe(1);
  await expect(badge).toHaveText('Signed in');
});

test('ACC-AUTHUI-561-SIGNIN-WAITING - the OAuth waiting status starts again with a second Sign in and ends on a refused Sign in, a terminal code, Start over, a provider error and the end of the command', async ({
  page,
  context
}) => {
  await mockSignInPages(context);
  const port = await freePort();
  const callback = `http://127.0.0.1:${port}/callback`;
  const address = `https://idp.example.test/authorize?redirect_uri=${encodeURIComponent(
    callback
  )}&state=STATEONE`;
  const server = http.createServer((_req, res) => res.end('ok'));
  await new Promise<void>(resolve =>
    server.listen(port, '127.0.0.1', () => resolve())
  );
  try {
    await openLab(page);
    await openAuthView(page, 'oauth');
    await startRelay(page, 'oauth', { mode: 'run-any', name: '' });
    const frame = authFrame(page);
    const field = frame.locator('#oauth-address');
    const signIn = frame.locator('#oauth-sign-in');
    const text = frame.locator('#oauth-status-text');
    const summary = frame.locator('#chooser-status-oauth');
    await expect(frame.locator('#oauth-reset')).toBeVisible({ timeout: 15000 });
    await stopClock(context);

    await field.fill(address);
    await clickOpensPage(context, signIn);
    await expect(text).toHaveText(RELAY_WAITING);
    await expect(summary).toHaveText('Waiting for the sign-in');
    await context.clock.fastForward(40000);
    await clickOpensPage(context, signIn);
    await expect(text).toHaveText(RELAY_WAITING);
    await context.clock.fastForward(59000);
    await expect(text).toHaveText(RELAY_WAITING);
    await context.clock.fastForward(1000);
    await expect(text).toHaveText(RELAY_READY);

    await clickOpensPage(context, signIn);
    await expect(text).toHaveText(RELAY_WAITING);
    await field.fill('http://example.test/no-https');
    await signIn.click();
    await expect(frame.locator('#oauth-status')).toHaveClass(/is-error/);
    await expect(summary).toHaveText('Ready to sign in');

    await field.fill('https://idp.example.test/authorize?state=STATEONE');
    await clickOpensPage(context, signIn);
    await expect(text).toContainText(
      'This sign-in does not return to the lab.'
    );
    await expect(frame.locator('#oauth-status')).not.toHaveClass(/is-busy/);

    await field.fill(address);
    await clickOpensPage(context, signIn);
    await expect(text).toHaveText(RELAY_WAITING);
    await frame.locator('#oauth-reset').click();
    await expect(text).toHaveText('Waiting for a sign-in address.');
    await expect(frame.locator('#oauth-status')).not.toHaveClass(/is-busy/);

    await field.fill(address);
    await clickOpensPage(context, signIn);
    await expect(text).toHaveText(RELAY_WAITING);
    await frame
      .locator('#oauth-answer')
      .fill(`${callback}?error=access_denied&state=STATEONE`);
    await frame.locator('#oauth-deliver').click();
    await expect(text).toHaveText(
      'The sign-in provider refused: access_denied'
    );
    await expect(frame.locator('#oauth-status')).not.toHaveClass(/is-busy/);

    await field.fill(address);
    await clickOpensPage(context, signIn);
    await expect(text).toHaveText(RELAY_WAITING);
    await stopRelays(page);
    await context.clock.fastForward(1000);
    await expect(text).toContainText('The command has ended.');
    await expect(frame.locator('#oauth-status')).not.toHaveClass(/is-busy/);
  } finally {
    server.close();
  }
});

test('DEF-AUTHUI-173-SAML-REPLACED - a replaced AWS SAML sign-in ends its waiting status, and a portal profile or CONFIG does not', async ({
  page,
  context
}) => {
  await mockSignInPages(context);
  const posts = await mockAwsSignIn(context, 'saml', 'saml-two');
  await openLab(page);
  seedSamlTwo();
  const frame = await openAwsProfile(page, 'saml-one');
  const row = (name: string) =>
    frame.locator(`.al-acct[data-profile="${name}"]`);
  const badge = frame.locator('#badge');
  await stopClock(context);
  await clickOpensPage(context, frame.locator('#go'));
  await expect(badge).toHaveText('Signing in');
  await row('portal-bare').click();
  await expect(frame.locator('.al-acct-title')).toHaveText('portal-bare');
  await expect(row('saml-one')).toContainText('Signing in');
  await frame.locator('#nav-config').click();
  await expect(frame.locator('#view-config')).toBeVisible();
  await expect(row('saml-one')).toContainText('Signing in');

  await row('saml-two').click();
  await expect(badge).toHaveText('Signed in');
  await expect(row('saml-one')).not.toContainText('Signing in');
  await frame.locator('#go').click(); // the same browser tab
  await expect(badge).toHaveText('Signing in');
  await expect(row('saml-one')).not.toContainText('Signing in');
  await frame.locator('#paste-title').click();
  await frame.locator('#paste').fill(SAML_B64);
  await frame.locator('#send').click();
  await expect.poll(() => posts.length).toBe(1);
  expect(posts[0].profile).toBe('saml-two');
  await expect(badge).toHaveText('Signed in');
  await expect(row('saml-one')).not.toContainText('Signing in');
});

test('DEF-AUTHUI-173-SAML-REPLACED - an AWS SAML sign-in that opens after another profile was selected takes over the wait, and a pasted answer ends it', async ({
  page,
  context
}) => {
  await mockSignInPages(context);
  const posts = await mockAwsSignIn(context, 'saml', 'saml-two');
  let release: () => void = () => undefined;
  const held = new Promise<void>(resolve => (release = resolve));
  await context.route('**/auth/start?profile=saml-one', async (r: any) => {
    await held;
    await r.continue();
  });
  await openLab(page);
  seedSamlTwo();
  const frame = await openAwsProfile(page, 'saml-one');
  const row = (name: string) =>
    frame.locator(`.al-acct[data-profile="${name}"]`);
  const badge = frame.locator('#badge');
  await stopClock(context);
  await frame.locator('#go').click();
  await row('saml-two').click();
  await clickOpensPage(context, frame.locator('#go'));
  await expect(badge).toHaveText('Signing in');
  await expect(row('saml-two')).toContainText('Signing in');
  release();
  await expect(row('saml-one')).toContainText('Signing in');
  await expect(row('saml-two')).not.toContainText('Signing in');
  await expect(badge).toHaveText('Signed in');
  await frame.locator('#paste-title').click();
  await frame.locator('#paste').fill(SAML_B64);
  await frame.locator('#send').click();
  await expect.poll(() => posts.length).toBe(1);
  expect(posts[0].profile).toBe('saml-two');
  await expect(row('saml-one')).not.toContainText('Signing in');
});

test('DEF-AUTHUI-174-SAML-REFUSED - a refused second Sign in ends the waiting status of an AWS SAML profile, also after the 30-second refresh', async ({
  page,
  context
}) => {
  await mockSignInPages(context);
  await openLab(page);
  await stopClock(context); // before the page loads: its refresh runs on this clock
  const frame = await openAwsProfile(page, 'saml-one');
  const row = frame.locator('.al-acct[data-profile="saml-one"]');
  const badge = frame.locator('#badge');
  await clickOpensPage(context, frame.locator('#go'));
  await expect(badge).toHaveText('Signing in');
  await context.route('**/auth/start?profile=saml-one', (r: any) =>
    r.fulfill({
      status: 400,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'refused by the bridge' })
    })
  );
  await frame.locator('#go').click();
  await expect(badge).toHaveText('Error');
  await expect(frame.locator('#error')).toContainText(
    'Sign-in could not start: refused by the bridge'
  );
  await expect.soft(row).not.toContainText('Signing in');
  await context.clock.fastForward(30000);
  await expect(badge).toHaveText('Signed in');
  await expect(row).not.toContainText('Signing in');
});

for (const [kind, opened, reason] of [
  ['portal', 'portal-cached', 'No access portal profile matched'],
  ['saml', 'saml-two', 'The profile that opened this sign-in is no longer']
] as const) {
  for (const action of ['rename', 'remove'] as const) {
    test(`DEF-AUTHUI-175-OPENER-GONE - ${
      action === 'rename'
        ? `a rename during a ${kind} sign-in keeps its waiting status, its 60 seconds and its answer`
        : `the ${kind} answer of a profile removed during its sign-in goes to no other profile and the page shows the reason`
    }`, async ({ page, context }) => {
      await mockSignInPages(context);
      const posts = await mockAwsSignIn(context, kind, 'renamed-one');
      const alerts: string[] = [];
      context.on('dialog', async (dialog: any) => {
        alerts.push(dialog.message());
        await dialog.accept();
      });
      await openLab(page);
      // Two portal profiles with one start URL and two SAML profiles.
      const start_url = SEED_STATE['portal-cached'].start_url;
      seedSamlTwo({
        'portal-bare': { ...SEED_STATE['portal-bare'], start_url }
      });
      const frame = await openAwsProfile(page, opened);
      const row = (name: string) =>
        frame.locator(`.al-acct[data-profile="${name}"]`);
      const bookmarklet = await frame
        .locator(kind === 'saml' ? '#bm' : '#pbm')
        .getAttribute('href');
      await stopClock(context);
      const popup = await clickOpensPage(context, frame.locator('#go'));
      await expect(frame.locator('#badge')).toHaveText('Signing in');
      if (kind === 'saml') await openRolePage(context, popup);
      else await popup.waitForURL(/acct\.portal/);
      await context.clock.fastForward(20000);

      await frame.locator('#nav-config').click();
      const cfg = frame.locator(`.al-cfg-row[data-cfg-row="${opened}"]`);
      await cfg.locator('.al-cfg-head').click();
      // Enter, not a click: a lab notification can cover the last row, and it stays while the clock stands still.
      if (action === 'rename') {
        await cfg.locator(`[data-rename="${opened}"]`).press('Enter');
        await cfg.locator('.al-cfg-rename-input').fill('renamed-one');
        if (kind === 'portal') {
          // The bridge renames the profile, but the page cannot reload its list.
          await context.route(
            '**/jupyterlab-vault-extension/auth/profiles',
            (r: any) => r.abort(),
            { times: 1 }
          );
        }
        await cfg.locator(`[data-rename-confirm="${opened}"]`).press('Enter');
        await expect(row('renamed-one')).toContainText('Signing in');
        await context.clock.fastForward(39000);
        await expect(row('renamed-one')).toContainText('Signing in');
        await context.clock.fastForward(1000);
        await expect(row('renamed-one')).not.toContainText('Signing in');
        await injectAndClickBookmarklet(popup, bookmarklet ?? '');
        await expect.poll(() => posts.length, { timeout: 15000 }).toBe(1);
        expect(posts[0].profile).toBe('renamed-one');
        await expect(frame.locator('.al-acct-title')).toHaveText('renamed-one');
        expect(alerts).toEqual([]);
      } else {
        await cfg.locator(`[data-remove="${opened}"]`).press('Enter');
        await cfg.locator(`[data-remove="${opened}"]`).press('Enter');
        await expect(row(opened)).toHaveCount(0);
        await injectAndClickBookmarklet(popup, bookmarklet ?? '');
        await expect
          .poll(() => alerts.length + posts.length, { timeout: 15000 })
          .toBe(1);
        expect(posts).toEqual([]);
        expect(alerts[0]).toContain(reason);
        await expect(frame.locator('#cfg-error')).toContainText(reason);
      }
    });
  }
}

for (const [result, route, answer] of [
  ['a refused start', 'start?profile=saml-one', { error: 'refused' }],
  [
    'a blocked sign-in tab',
    'start?profile=saml-one',
    { url: 'https://login.microsoftonline.com/late' }
  ],
  ['a failed answer', 'saml', { error: 'refused' }]
] as const) {
  test(`DEF-AUTHUI-176-LATE-RESULT - ${result} of an AWS SAML profile is not drawn on the profile selected since`, async ({
    page,
    context
  }) => {
    await mockSignInPages(context);
    await openLab(page);
    seedSamlTwo();
    const frame = await openAwsProfile(page, 'saml-one');
    const row = (name: string) =>
      frame.locator(`.al-acct[data-profile="${name}"]`);
    const badge = frame.locator('#badge');
    const release = await holdAnswer(
      context,
      frame,
      route,
      'error' in answer ? 400 : 200,
      answer
    );
    await blockPopups(frame);
    if (route === 'saml') {
      await frame.locator('#paste-title').click();
      await frame.locator('#paste').fill(SAML_B64);
      await frame.locator('#send').click();
      await expect(badge).toHaveText('Signing in');
    } else {
      await frame.locator('#go').click();
    }
    await row('saml-two').click();
    await expect(frame.locator('.al-acct-title')).toHaveText('saml-two');
    await release();
    await expect.soft(badge).toHaveText('Signed in');
    await expect.soft(frame.locator('#error')).toBeHidden();
    await expect.soft(frame.locator('#go-link')).toBeHidden();
    // The profile of the request shows its own status and can sign in again.
    await row('saml-one').click();
    await expect(badge).toHaveText('Signed in');
    await expect(row('saml-one')).not.toContainText('Signing in');
    await expect(frame.locator('#go')).toBeEnabled();
  });
}

test('DEF-AUTHUI-176-LATE-RESULT - the link Open sign-in page of one AWS profile does not move to the profile whose sign-in ends later', async ({
  page,
  context
}) => {
  await mockSignInPages(context);
  await openLab(page);
  seedSamlTwo();
  const frame = await openAwsProfile(page, 'saml-one');
  const release = await holdAnswer(context, frame, 'saml', 200, {
    profile: 'saml-one',
    role: 'AWSAdministratorAccess',
    expires: '2099-01-01T00:00:00+00:00'
  });
  await blockPopups(frame);
  await frame.locator('#paste-title').click();
  await frame.locator('#paste').fill(SAML_B64);
  await frame.locator('#send').click();
  await frame.locator('.al-acct[data-profile="saml-two"]').click();
  await frame.locator('#go').click();
  await expect(frame.locator('#go-link')).toBeVisible();
  await release();
  await expect(frame.locator('.al-acct-title')).toHaveText('saml-one');
  await expect(frame.locator('#go-link')).toBeHidden();
  await expect(frame.locator('#error')).toBeHidden();
});

test('DEF-AUTHUI-176-LATE-RESULT - a failed cache, copy, Auto-renew or renewal request of an AWS portal profile shows no reason on the profile selected since', async ({
  page,
  context
}) => {
  await openLab(page);
  for (const [control, route, refresh_token] of [
    ['#cache', 'settings', false],
    ['#copy-secrets', 'token?profile=portal-cached', false],
    ['#renew-now', 'renew', false],
    ['#lasting', 'portal-device', false],
    ['#lasting', 'portal-device', true]
  ] as const) {
    fs.writeFileSync(
      AUTH_STATE,
      JSON.stringify({
        ...SEED_STATE,
        'portal-cached': {
          ...SEED_STATE['portal-cached'],
          auto_renew: true,
          refresh_token
        }
      })
    );
    const frame = await openAwsProfile(page, 'portal-cached');
    const release = await holdAnswer(context, frame, route, 400, {
      error: 'refused'
    });
    await frame.locator(control).click();
    await frame.locator('.al-acct[data-profile="portal-bare"]').click();
    await expect(frame.locator('.al-acct-title')).toHaveText('portal-bare');
    await release();
    await expect
      .soft(frame.locator('#error'), `${control} ${refresh_token}`)
      .toBeHidden();
  }
});

for (const approved of [true, false]) {
  test(`DEF-AUTHUI-182-RENEW-WAIT - an Auto-renew approval whose code expires ${
    approved
      ? 'while the bridge waits for the vault unlock is not cancelled'
      : 'before the owner approves is cancelled at the next poll'
  }`, async ({ page, context }) => {
    const posts: any[] = [];
    let polls = 0;
    let unlock: () => void = () => undefined;
    const unlocked = new Promise<void>(resolve => (unlock = resolve));
    await context.route(
      '**/jupyterlab-vault-extension/auth/portal-device*',
      async (r: any) => {
        let answer: object = { status: 'pending' };
        if (r.request().method() === 'POST') {
          posts.push(r.request().postDataJSON());
          answer = {
            url: 'https://device.example.test/',
            user_code: 'ABCD-EFGH',
            expires_in: 600
          };
        } else {
          polls++;
          if (approved) {
            await unlocked;
            answer = { status: 'done', expires: '2099-01-01T00:00:00+00:00' };
          }
        }
        await r.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(answer)
        });
      }
    );
    await openLab(page);
    await stopClock(context); // before the page loads: its timers run on this clock
    const frame = await openAwsProfile(page, 'portal-cached');
    await frame.locator('#lasting').click();
    await expect(frame.locator('#lasting-code')).toHaveText('ABCD-EFGH');
    await context.clock.fastForward(2000);
    await expect.poll(() => polls).toBe(1);
    await context.clock.fastForward(600000);
    if (approved) {
      await expect(frame.locator('#lasting-expiry')).toHaveText('Code expired');
      await context.clock.fastForward(500); // the next tick of this approval comes before the first one of portal-bare
      await frame.locator('.al-acct[data-profile="portal-bare"]').click();
      await frame.locator('#lasting').click();
      await expect(frame.locator('#lasting-code')).toHaveText('ABCD-EFGH');
      await context.clock.fastForward(500);
      await expect(frame.locator('#lasting-expiry')).toHaveText(
        'Code expires in 10:00'
      );
      await frame.locator('.al-acct[data-profile="portal-cached"]').click();
      await expect(frame.locator('#lasting-expiry')).toHaveText('Code expired');
      fs.writeFileSync(
        AUTH_STATE,
        JSON.stringify({
          ...SEED_STATE,
          'portal-cached': {
            ...SEED_STATE['portal-cached'],
            auto_renew: true,
            refresh_token: true
          }
        })
      );
      unlock();
      await expect(frame.locator('#lasting-card')).toBeHidden();
      await expect(frame.locator('#lasting')).toHaveAttribute(
        'aria-checked',
        'true'
      );
      await expect(frame.locator('#error')).toBeHidden();
      expect(posts).toEqual([
        { profile: 'portal-cached' },
        { profile: 'portal-bare' }
      ]);
    } else {
      await expect
        .poll(async () => {
          await context.clock.fastForward(2000);
          return posts.length;
        })
        .toBe(2);
      expect(posts[1]).toEqual({ profile: 'portal-cached', cancel: true });
      await expect(frame.locator('#error')).toHaveText(
        'Auto-renew failed: the approval code expired'
      );
      await expect(frame.locator('#lasting-card')).toBeHidden();
    }
  });
}

for (const action of ['rename', 'remove'] as const) {
  test(`DEF-AUTHUI-177-START-RENAME - ${
    action === 'rename'
      ? 'an AWS SAML sign-in whose profile is renamed while it starts waits, ends and is answered under the new name'
      : 'an AWS SAML sign-in whose profile is removed while it starts opens no page and records no wait'
  }`, async ({ page, context }) => {
    await mockSignInPages(context);
    const posts = await mockAwsSignIn(context, 'saml', 'renamed-one');
    await openLab(page);
    seedSamlTwo();
    await stopClock(context); // before the page loads: its refresh runs on this clock
    const frame = await openAwsProfile(page, 'saml-two');
    const row = (name: string) =>
      frame.locator(`.al-acct[data-profile="${name}"]`);
    const bookmarklet = await frame.locator('#bm').getAttribute('href');
    const release = await holdAnswer(
      context,
      frame,
      'start?profile=saml-two',
      200,
      { url: 'https://login.microsoftonline.com/late' }
    );
    await frame.locator('#go').click();
    await frame.locator('#nav-config').click();
    const cfg = frame.locator('.al-cfg-row[data-cfg-row="saml-two"]');
    await cfg.locator('.al-cfg-head').click();
    // The 30-second refresh reloads the list while the start request is open.
    const reload = async () => {
      const reloaded = page.waitForResponse(/\/auth\/profiles$/);
      await context.clock.fastForward(30000);
      await (await reloaded).finished();
    };
    await reload();
    if (action === 'rename') {
      await cfg.locator('[data-rename="saml-two"]').press('Enter');
      await cfg.locator('.al-cfg-rename-input').fill('renamed-one');
      await cfg.locator('[data-rename-confirm="saml-two"]').press('Enter');
      await expect(row('renamed-one')).toBeVisible();
      const popup = context.waitForEvent('page');
      await release();
      await expect(row('renamed-one')).toContainText('Signing in');
      await context.clock.fastForward(59000);
      await expect(row('renamed-one')).toContainText('Signing in');
      await context.clock.fastForward(1000);
      await expect(row('renamed-one')).not.toContainText('Signing in');
      await openRolePage(context, await popup);
      await injectAndClickBookmarklet(await popup, bookmarklet ?? '');
      await expect.poll(() => posts.length, { timeout: 15000 }).toBe(1);
      expect(posts[0].profile).toBe('renamed-one');
    } else {
      await cfg.locator('[data-remove="saml-two"]').press('Enter');
      await cfg.locator('[data-remove="saml-two"]').press('Enter');
      await expect(row('saml-two')).toHaveCount(0);
      const pages = context.pages().length;
      await release();
      expect.soft(context.pages().length).toBe(pages);
      // A new profile of that name shows no wait of the removed one.
      seedSamlTwo();
      await reload();
      await expect(row('saml-two')).toBeVisible();
      await expect(row('saml-two')).not.toContainText('Signing in');
    }
  });
}

for (const [result, status, answer] of [
  ['a failed', 400, { error: 'refused' }],
  [
    'a successful',
    200,
    {
      profile: 'saml-two',
      role: 'AWSAdministratorAccess',
      expires: '2099-01-01T00:00:00+00:00'
    }
  ]
] as const) {
  test(`DEF-AUTHUI-177-START-RENAME - ${result} AWS SAML answer whose profile is renamed while it is sent keeps its status and shows its result under the new name`, async ({
    page,
    context
  }) => {
    await openLab(page);
    seedSamlTwo();
    const frame = await openAwsProfile(page, 'saml-two');
    const row = frame.locator('.al-acct[data-profile="renamed-one"]');
    const release = await holdAnswer(context, frame, 'saml', status, answer);
    await frame.locator('#paste-title').click();
    await frame.locator('#paste').fill(SAML_B64);
    await frame.locator('#send').click();
    await frame.locator('#nav-config').click();
    const cfg = frame.locator('.al-cfg-row[data-cfg-row="saml-two"]');
    await cfg.locator('.al-cfg-head').click();
    await cfg.locator('[data-rename="saml-two"]').press('Enter');
    await cfg.locator('.al-cfg-rename-input').fill('renamed-one');
    await cfg.locator('[data-rename-confirm="saml-two"]').press('Enter');
    await expect(row).toBeVisible();
    await expect.soft(row).toContainText('Assuming the role');
    if (status === 400) await row.click(); // a successful answer opens its profile itself
    await release();
    await expect(frame.locator('.al-acct-title')).toHaveText('renamed-one');
    if (status === 400) {
      await expect(frame.locator('#error')).toHaveText(
        'Sign-in failed: refused'
      );
    }
    await expect(row).not.toContainText('Signing in');
  });
}

test('DEF-AUTHUI-179-RENAME-ANSWER - an accepted AWS SAML answer opens its profile, and the rename that waited for the answer moves the open view to the new name', async ({
  page,
  context
}) => {
  await openLab(page);
  seedSamlTwo();
  const frame = await openAwsProfile(page, 'saml-two');
  const release = await holdAnswer(context, frame, 'saml', 200, {
    profile: 'saml-two',
    role: 'AWSAdministratorAccess',
    expires: '2099-01-01T00:00:00+00:00'
  });
  await context.route(
    '**/jupyterlab-vault-extension/auth/rename',
    async (r: any) => {
      const response = await r.fetch(); // the bridge renames the profile
      await release(); // the page gets the sign-in answer and the new list first
      await expect(
        frame.locator('.al-acct[data-profile="renamed-one"]')
      ).toBeVisible();
      await r.fulfill({ response });
    }
  );
  await frame.locator('#paste-title').click();
  await frame.locator('#paste').fill(SAML_B64);
  await frame.locator('#send').click();
  await frame.locator('#nav-config').click();
  const cfg = frame.locator('.al-cfg-row[data-cfg-row="saml-two"]');
  await cfg.locator('.al-cfg-head').click();
  await cfg.locator('[data-rename="saml-two"]').press('Enter');
  await cfg.locator('.al-cfg-rename-input').fill('renamed-one');
  await cfg.locator('[data-rename-confirm="saml-two"]').press('Enter');
  await expect(frame.locator('.al-acct-title')).toHaveText('renamed-one');
  await expect(frame.locator('#badge')).toHaveText('Signed in');
});

for (const [profile, name, refusal, reason] of [
  [
    'saml-two',
    'saml-one',
    'before',
    "Profile not renamed: profile 'saml-one' already exists in ~/.aws/config or the bridge state"
  ],
  [
    'saml-two',
    'saml-one',
    'after',
    "Profile not renamed: profile 'saml-one' already exists in ~/.aws/config or the bridge state"
  ],
  [
    'saml-one',
    'saml-two',
    'after',
    "saml-one: Profile not renamed: profile 'saml-two' already exists in ~/.aws/config or the bridge state"
  ],
  [
    'saml-two',
    'renamed-one',
    'after',
    'Profile renamed; the list could not be reloaded: auth/profiles unavailable (network)'
  ]
] as const) {
  test(`DEF-AUTHUI-181-RENAME-REASON - the rename of ${profile} to ${name} that ends ${refusal} the reload of an accepted answer of saml-two shows its reason in the open view`, async ({
    page,
    context
  }) => {
    await openLab(page);
    seedSamlTwo();
    const frame = await openAwsProfile(page, 'saml-two');
    const title = frame.locator('.al-acct-title');
    const error = frame.locator('#error');
    const release = await holdAnswer(context, frame, 'saml', 200, {
      profile: 'saml-two',
      role: 'AWSAdministratorAccess',
      expires: '2099-01-01T00:00:00+00:00'
    });
    let released: Promise<void> | undefined;
    let reload: () => void = () => undefined;
    const reloaded = new Promise<void>(resolve => (reload = resolve));
    const list = '**/jupyterlab-vault-extension/auth/profiles';
    await context.route(
      '**/jupyterlab-vault-extension/auth/rename',
      async (r: any) => {
        const response = await r.fetch();
        if (refusal === 'before') {
          await context.route(list, async (l: any) => {
            await reloaded;
            await l.continue();
          });
          released = release(); // its own request for the list waits too
        } else await release();
        await expect(title).toBeVisible();
        if (name === 'renamed-one') {
          await context.route(list, (l: any) => l.abort());
        }
        await r.fulfill({ response });
      }
    );
    await frame.locator('#paste-title').click();
    await frame.locator('#paste').fill(SAML_B64);
    await frame.locator('#send').click();
    await frame.locator('#nav-config').click();
    const cfg = frame.locator(`.al-cfg-row[data-cfg-row="${profile}"]`);
    await cfg.locator('.al-cfg-head').click();
    await cfg.locator(`[data-rename="${profile}"]`).press('Enter');
    await cfg.locator('.al-cfg-rename-input').fill(name);
    await cfg.locator(`[data-rename-confirm="${profile}"]`).press('Enter');
    await expect(error).toHaveText(reason);
    if (refusal === 'before') {
      const drawn = await title.elementHandle();
      reload();
      await released;
      await expect
        .poll(() => drawn.evaluate((el: Element) => el.isConnected))
        .toBe(false);
      await expect(error).toHaveText(reason);
    }
    await expect(error).toBeVisible();
  });
}

test('DEF-AUTHUI-181-RENAME-REASON - the reason of a refused rename goes to the profile when an accepted answer closes CONFIG after it', async ({
  page,
  context
}) => {
  await openLab(page);
  seedSamlTwo();
  const frame = await openAwsProfile(page, 'saml-two');
  const release = await holdAnswer(context, frame, 'saml', 200, {
    profile: 'saml-two',
    role: 'AWSAdministratorAccess',
    expires: '2099-01-01T00:00:00+00:00'
  });
  await frame.locator('#paste-title').click();
  await frame.locator('#paste').fill(SAML_B64);
  await frame.locator('#send').click();
  await frame.locator('#nav-config').click();
  const cfg = frame.locator('.al-cfg-row[data-cfg-row="saml-two"]');
  await cfg.locator('.al-cfg-head').click();
  await cfg.locator('[data-rename="saml-two"]').press('Enter');
  await cfg.locator('.al-cfg-rename-input').fill('saml-one');
  await cfg.locator('[data-rename-confirm="saml-two"]').press('Enter');
  const reason =
    "Profile not renamed: profile 'saml-one' already exists in ~/.aws/config or the bridge state";
  await expect(frame.locator('#cfg-error')).toHaveText(reason);
  await release();
  await expect(frame.locator('.al-acct-title')).toHaveText('saml-two');
  await expect(frame.locator('#error')).toHaveText(reason);
  await expect(frame.locator('#error')).toBeVisible();
});

test('DEF-AUTHUI-181-RENAME-REASON - the reason of a refused Add configuration goes to the open view with the typed name when an accepted answer closes CONFIG', async ({
  page,
  context
}) => {
  await openLab(page);
  seedSamlTwo();
  const frame = await openAwsProfile(page, 'saml-two');
  const release = await holdAnswer(context, frame, 'saml', 200, {
    profile: 'saml-two',
    role: 'AWSAdministratorAccess',
    expires: '2099-01-01T00:00:00+00:00'
  });
  await frame.locator('#paste-title').click();
  await frame.locator('#paste').fill(SAML_B64);
  await frame.locator('#send').click();
  await frame.locator('#nav-config').click();
  await frame.locator('#cfg-add-toggle').click();
  await frame.locator('#cfg-add-profile').fill('bad name!');
  await frame.locator('#cfg-add-submit').click();
  const reason =
    'Configuration not added: profile must be 1-64 characters of letters, digits, _ . - and start with a letter or digit';
  await expect(frame.locator('#cfg-add-error')).toHaveText(reason);
  await release();
  await expect(frame.locator('.al-acct-title')).toHaveText('saml-two');
  await expect(frame.locator('#cfg-add')).toHaveCount(0);
  await expect(frame.locator('#error')).toHaveText(`bad name!: ${reason}`);
  await expect(frame.locator('#error')).toBeVisible();
});

test('DEF-AUTHUI-181-RENAME-REASON - the reason of a refused rename shows in CONFIG when CONFIG was opened again before the answer', async ({
  page,
  context
}) => {
  await openLab(page);
  seedSamlTwo();
  const frame = await openAwsProfile(page, 'saml-two');
  await frame.locator('#nav-config').click();
  const cfg = frame.locator('.al-cfg-row[data-cfg-row="saml-two"]');
  await cfg.locator('.al-cfg-head').click();
  await cfg.locator('[data-rename="saml-two"]').press('Enter');
  await cfg.locator('.al-cfg-rename-input').fill('saml-one');
  const release = await holdAnswer(context, frame, 'rename', 400, {
    error: 'refused'
  });
  await cfg.locator('[data-rename-confirm="saml-two"]').press('Enter');
  await frame.locator('.al-acct[data-profile="saml-two"]').click();
  await frame.locator('#nav-config').click();
  await release();
  await expect(frame.locator('#cfg-error')).toHaveText(
    'saml-two: Profile not renamed: refused'
  );
  await expect(frame.locator('#cfg-error')).toBeVisible();
});

test('DEF-AUTHUI-181-RENAME-REASON - a reason that names its profile keeps the name once when an accepted answer of another profile closes CONFIG', async ({
  page,
  context
}) => {
  await openLab(page);
  seedSamlTwo();
  const frame = await openAwsProfile(page, 'saml-one');
  const accept = await holdAnswer(context, frame, 'saml', 200, {
    profile: 'saml-one',
    role: 'AWSAdministratorAccess',
    expires: '2099-01-01T00:00:00+00:00'
  });
  const refuse = await holdAnswer(context, frame, 'rename', 400, {
    error: 'refused'
  });
  await frame.locator('#paste-title').click();
  await frame.locator('#paste').fill(SAML_B64);
  await frame.locator('#send').click();
  await frame.locator('#nav-config').click();
  const cfg = frame.locator('.al-cfg-row[data-cfg-row="saml-two"]');
  await cfg.locator('.al-cfg-head').click();
  await cfg.locator('[data-rename="saml-two"]').press('Enter');
  await cfg.locator('.al-cfg-rename-input').fill('renamed-one');
  await cfg.locator('[data-rename-confirm="saml-two"]').press('Enter');
  await frame.locator('.al-acct[data-profile="saml-two"]').click();
  await frame.locator('#nav-config').click();
  await refuse();
  const reason = 'saml-two: Profile not renamed: refused';
  await expect(frame.locator('#cfg-error')).toHaveText(reason);
  await accept();
  await expect(frame.locator('.al-acct-title')).toHaveText('saml-one');
  await expect(frame.locator('#error')).toHaveText(reason);
  await expect(frame.locator('#error')).toBeVisible();
});

for (const [status, answer, cue] of [
  [200, { kind: 'portal-token', token: 'SYNTHETIC-PORTAL-TOKEN' }, 'copied'],
  [400, { error: 'refused' }, 'Copy failed']
] as const) {
  test(`DEF-AUTHUI-178-COPY-CUE - the cue "${cue}" is not drawn for a cached-secret icon that left the page`, async ({
    page,
    context
  }) => {
    await mockCachedToken(context);
    await openLab(page);
    await stopClock(context); // a drawn cue stays
    const row = (name: string) => `.al-acct[data-profile="${name}"]`;
    for (const next of [row('portal-bare'), '#nav-config']) {
      const frame = await openAwsProfile(page, 'portal-cached');
      await frame.locator('body').evaluate(() => {
        Object.defineProperty(navigator, 'clipboard', {
          configurable: true,
          value: { writeText: async () => undefined }
        });
      });
      const release = await holdAnswer(
        context,
        frame,
        'token?profile=portal-cached',
        status,
        answer
      );
      await frame.locator('#token-status .al-tok-cached').click();
      await frame.locator(next).click();
      await expect(frame.locator('#token-status .al-tok-cached')).toBeHidden();
      await release();
      await expect
        .soft(frame.locator('.al-copy-cue'), `after a click on ${next}`)
        .toHaveCount(0);
      // An icon that is on the page shows the cue.
      await frame.locator(`${row('portal-cached')} .al-tok-cached`).click();
      await expect(frame.locator('.al-copy-cue')).toHaveText(cue);
      await context.clock.fastForward(1500);
      await expect(frame.locator('.al-copy-cue')).toHaveCount(0);
    }
  });
}

test('DEF-AUTHUI-178-COPY-CUE - a failed copy shows its reason and no cue when the 30-second refresh replaced the icon', async ({
  page,
  context
}) => {
  await mockCachedToken(context);
  await openLab(page);
  await stopClock(context); // before the page loads: its refresh runs on this clock
  const frame = await openAwsProfile(page, 'portal-cached');
  const release = await holdAnswer(
    context,
    frame,
    'token?profile=portal-cached',
    400,
    { error: 'refused' }
  );
  const icon = frame.locator('#token-status .al-tok-cached');
  const clicked = await icon.elementHandle();
  await icon.click();
  await context.clock.fastForward(30000);
  await expect
    .poll(() => clicked.evaluate((el: Element) => el.isConnected))
    .toBe(false);
  await release();
  await expect.soft(frame.locator('.al-copy-cue')).toHaveCount(0);
  await expect(frame.locator('#error')).toHaveText('Copy failed: refused');
});

test('ACC-AUTHUI-561-SIGNIN-WAITING - AWS azlogin and static vault profiles show no waiting status after Sign in', async ({
  page,
  context
}) => {
  await mockSignInPages(context);
  await openLab(page);
  const setup_link = 'https://idp.example.test/external';
  seedSamlTwo({
    'saml-two': {
      ...SEED_STATE['saml-one'],
      method: 'saml-azlogin',
      setup_link
    },
    'static-one': { ...SEED_STATE['static-one'], setup_link }
  });
  for (const profile of ['saml-two', 'static-one']) {
    const frame = await openAwsProfile(page, profile);
    const badge = frame.locator('#badge');
    const before = (await badge.textContent()) ?? '';
    const popup = await clickOpensPage(context, frame.locator('#go'));
    await popup.waitForURL(setup_link);
    await expect(badge).toHaveText(before);
    await expect(badge).not.toHaveAttribute('data-status', 'busy');
    await expect(
      frame.locator(`.al-acct[data-profile="${profile}"]`)
    ).not.toContainText('Signing in');
    await popup.close();
  }
});
