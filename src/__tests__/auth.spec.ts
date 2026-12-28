/// <reference types="node" />
/**
 * Unit tests for the Authentication tab, its four palette commands and the vault
 * panel's authentication button. The command palette and the stock icons are faked;
 * the Authentication widget and the vault panel render into jsdom.
 */

import * as fs from 'fs';
import * as path from 'path';

import { ITranslator } from '@jupyterlab/translation';

import { MessageLoop } from '@lumino/messaging';

const mockAskSecret = jest.fn();
const mockLaunch = jest.fn();

jest.mock('@jupyterlab/application', () => ({}));
jest.mock('@jupyterlab/apputils', () => ({
  ICommandPalette: 'ICommandPalette',
  Notification: {
    warning: jest.fn(),
    error: jest.fn(),
    emit: jest.fn(),
    dismiss: jest.fn(),
    manager: { notifications: [], changed: { connect: () => undefined } }
  },
  Dialog: class {
    static cancelButton(o: any = {}): any {
      return { accept: false, ...o };
    }
    static okButton(o: any = {}): any {
      return { accept: true, ...o };
    }
    constructor(readonly options: any) {}
    reject(): void {}
  }
}));
jest.mock('@jupyterlab/coreutils', () => ({
  URLExt: {
    join: (...parts: string[]) =>
      parts
        .filter(Boolean)
        .join('/')
        .replace(/\/+/g, '/')
        .replace(/^([a-z]+:)\//, '$1//')
  }
}));
jest.mock('@jupyterlab/ui-components', () => {
  const stock = () => ({ element: () => document.createElement('span') });
  class LabIcon {
    readonly name: string;
    readonly svgstr: string;
    constructor(options: { name: string; svgstr?: string }) {
      this.name = options.name;
      this.svgstr = options.svgstr ?? '';
    }
    element(): HTMLElement {
      const span = document.createElement('span');
      span.dataset.icon = this.name;
      if (this.svgstr) {
        const parsed = new DOMParser().parseFromString(
          this.svgstr,
          'image/svg+xml'
        ).documentElement;
        span.appendChild(document.importNode(parsed, true));
      }
      return span;
    }
  }
  return {
    addIcon: stock(),
    copyIcon: stock(),
    deleteIcon: stock(),
    editIcon: stock(),
    filterIcon: stock(),
    folderIcon: stock(),
    lockIcon: stock(),
    refreshIcon: stock(),
    settingsIcon: stock(),
    LabIcon,
    MenuSvg: class {
      readonly aboutToClose = { connect: () => undefined };
      constructor(_options: any) {}
      addClass(): void {}
      addItem(): void {}
      open(): void {}
      close(): void {}
    }
  };
});
jest.mock('../passphrase', () => ({
  askSecret: (...a: any[]) => mockAskSecret(...a),
  launchWithEscape: (...a: any[]) => mockLaunch(...a)
}));
jest.mock('../vault/dialogs', () => ({
  ADD_MFA: 'Add password and authenticator app',
  NEW_RECOVERY: 'Create vault',
  askNewPassword: jest.fn(),
  askProof: jest.fn(),
  askRevealProof: jest.fn(),
  askUnlockCode: jest.fn(),
  chooseEntryType: jest.fn(),
  chooseFirstMethod: jest.fn(),
  chooseUnlockMethod: jest.fn(),
  confirmDelete: jest.fn(),
  cookieExpired: () => false,
  editEntry: jest.fn(),
  entryTypeLabel: (type: string) => type,
  expiredBadge: () => document.createElement('span'),
  registerMfa: jest.fn(),
  registerWithProof: jest.fn(),
  sentence: (text: string) => text,
  unlockWithPair: jest.fn(),
  viewEntry: jest.fn()
}));

import {
  AUTH_AWS_COMMAND,
  AUTH_OAUTH_COMMAND,
  AUTH_OPEN_COMMAND,
  AUTH_SAML_COMMAND,
  AUTH_WIDGET_ID,
  authPageUrl,
  authPlugin,
  AuthenticationWidget
} from '../auth/plugin';
import { VaultPanel } from '../vault/panel';

const COMMANDS = [
  [AUTH_OPEN_COMMAND, 'Open authentication', 'chooser'],
  [AUTH_AWS_COMMAND, 'Open AWS bridge', 'aws'],
  [AUTH_SAML_COMMAND, 'Open SAML bridge', 'saml'],
  [AUTH_OAUTH_COMMAND, 'Open OAuth bridge', 'oauth']
] as const;

function fakeApp(): {
  app: any;
  commands: Map<string, any>;
  palette: { addItem: jest.Mock };
} {
  const commands = new Map<string, any>();
  return {
    app: {
      commands: {
        addCommand: jest.fn((id: string, options: any) =>
          commands.set(id, options)
        ),
        execute: jest.fn()
      },
      serviceManager: { serverSettings: { baseUrl: 'http://host/' } },
      shell: { add: jest.fn(), activateById: jest.fn() }
    },
    commands,
    palette: { addItem: jest.fn() }
  };
}

describe('Authentication plugin commands', () => {
  it('registers the four commands with their ids, labels and palette category', () => {
    const { app, commands, palette } = fakeApp();
    authPlugin.activate!(app, palette as any, null);
    expect(Array.from(commands.keys())).toEqual(COMMANDS.map(([id]) => id));
    for (const [id, label] of COMMANDS) {
      expect(commands.get(id).label).toBe(label);
    }
    expect(palette.addItem.mock.calls.map(call => call[0])).toEqual(
      COMMANDS.map(([id]) => ({ command: id, category: 'Authentication' }))
    );
  });

  it('declares the palette and translator optional and auto-starts', () => {
    expect(authPlugin.autoStart).toBe(true);
    expect(authPlugin.optional).toContain('ICommandPalette');
    expect(authPlugin.optional).toContain(ITranslator);
    expect(authPlugin.requires ?? []).not.toContain('ICommandPalette');
    expect(authPlugin.requires ?? []).not.toContain(ITranslator);
  });

  it.each(COMMANDS)(
    '%s opens the one Authentication tab at the requested view in the main area',
    async (id: string, _label: string, view: string) => {
      const { app, commands } = fakeApp();
      authPlugin.activate!(app, null, null);
      await commands.get(id).execute();
      expect(app.shell.add).toHaveBeenCalledTimes(1);
      const widget = app.shell.add.mock.calls[0][0];
      expect(app.shell.add.mock.calls[0][1]).toBe('main');
      expect(widget).toBeInstanceOf(AuthenticationWidget);
      expect(widget.id).toBe(AUTH_WIDGET_ID);
      expect(widget.title.label).toBe('Authentication');
      expect(widget.title.caption).toBe('Authentication');
      expect(widget.title.closable).toBe(true);
      expect((widget.title.icon as any).svgstr).toContain('fill="#ffb84d"');
      expect((widget.title.icon as any).svgstr).toContain('fill="#f90"');
      expect((widget.title.icon as any).svgstr).toContain('fill="#c76f00"');
      const iframe = widget.node.querySelector('iframe')!;
      expect(iframe).not.toBeNull();
      expect(iframe.getAttribute('title')).toBe('Authentication');
      expect(iframe.getAttribute('aria-label')).toBe('Authentication');
      const src = iframe.getAttribute('src') ?? '';
      expect(
        src.endsWith(`/jupyterlab-vault-extension/auth/page?view=${view}`)
      ).toBe(true);
      expect(new URL(src, 'http://host').searchParams.get('view')).toBe(view);
      expect(widget.view).toBe(view);
      expect(app.shell.activateById).toHaveBeenCalledWith(AUTH_WIDGET_ID);
    }
  );

  it('focuses the Authentication iframe when the open command activates the tab', async () => {
    const { app, commands } = fakeApp();
    authPlugin.activate!(app, null, null);
    const focusSpy = jest.spyOn(HTMLIFrameElement.prototype, 'focus');
    await commands.get(AUTH_OPEN_COMMAND).execute();
    const widget = app.shell.add.mock.calls[0][0] as AuthenticationWidget;
    const iframe = widget.node.querySelector('iframe') as HTMLIFrameElement;
    widget.activate();
    MessageLoop.flush();
    expect(focusSpy).toHaveBeenCalledTimes(1);
    expect(focusSpy.mock.instances[0]).toBe(iframe);
    expect(app.shell.activateById.mock.invocationCallOrder[0]).toBeLessThan(
      focusSpy.mock.invocationCallOrder[0]
    );
    await commands.get(AUTH_AWS_COMMAND).execute();
    widget.activate();
    MessageLoop.flush();
    expect(focusSpy).toHaveBeenCalledTimes(2);
    expect(focusSpy.mock.instances[1]).toBe(iframe);
    focusSpy.mockRestore();
  });

  it('reuses the single widget and points its iframe at each requested view', async () => {
    const { app, commands } = fakeApp();
    authPlugin.activate!(app, null, null);
    await commands.get(AUTH_AWS_COMMAND).execute();
    const widget = app.shell.add.mock.calls[0][0] as AuthenticationWidget;
    await commands.get(AUTH_SAML_COMMAND).execute();
    await commands.get(AUTH_OPEN_COMMAND).execute();
    expect(app.shell.add).toHaveBeenCalledTimes(1);
    expect(app.shell.add.mock.calls[0][0]).toBe(widget);
    expect(widget.view).toBe('chooser');
    const src = widget.node.querySelector('iframe')!.getAttribute('src') ?? '';
    expect(src.endsWith('?view=chooser')).toBe(true);
    expect(app.shell.activateById).toHaveBeenCalledTimes(3);
    expect(app.shell.activateById).toHaveBeenLastCalledWith(widget.id);
  });

  it('creates a new widget after the previous one is disposed and disposes cleanly', async () => {
    const { app, commands } = fakeApp();
    authPlugin.activate!(app, null, null);
    await commands.get(AUTH_OPEN_COMMAND).execute();
    const first = app.shell.add.mock.calls[0][0] as AuthenticationWidget;
    first.dispose();
    expect(first.isDisposed).toBe(true);
    expect(first.node.querySelector('iframe')).toBeNull();
    await commands.get(AUTH_AWS_COMMAND).execute();
    expect(app.shell.add).toHaveBeenCalledTimes(2);
    const second = app.shell.add.mock.calls[1][0] as AuthenticationWidget;
    expect(second).not.toBe(first);
    expect(second.isDisposed).toBe(false);
    expect(second.view).toBe('aws');
  });

  it('adds no sidebar panel or activity-bar item, only the main-area tab', async () => {
    const { app, commands } = fakeApp();
    authPlugin.activate!(app, { addItem: jest.fn() } as any, null);
    await commands.get(AUTH_OPEN_COMMAND).execute();
    expect(app.shell.add).toHaveBeenCalledTimes(1);
    expect(app.shell.add.mock.calls[0][1]).toBe('main');
    // The shell fake has only add and activateById: a left or right add would be
    // recorded here, and the plugin never registers a sidebar command either.
    expect(
      app.shell.add.mock.calls.every((call: any[]) => call[1] === 'main')
    ).toBe(true);
    expect(app.shell.add.mock.calls[0][0].title.label).toBe('Authentication');
  });

  it('composes the page address from the server base URL', () => {
    expect(authPageUrl('http://host/', 'saml')).toBe(
      'http://host/jupyterlab-vault-extension/auth/page?view=saml'
    );
    expect(authPageUrl('/prefix/', 'oauth')).toBe(
      '/prefix/jupyterlab-vault-extension/auth/page?view=oauth'
    );
  });
});

describe('Vault panel authentication button', () => {
  const baseCss = fs.readFileSync(
    path.resolve(__dirname, '..', '..', 'style', 'base.css'),
    'utf8'
  );

  function panel(execute = jest.fn()): VaultPanel {
    return new VaultPanel({
      api: {} as any,
      openSettings: jest.fn(),
      execute,
      host: 'lab.example.com'
    });
  }

  it('renders the header buttons in the order +, authentication, lock, filter, refresh, settings', () => {
    const instance = panel();
    const header = instance.node.querySelector(
      '.jp-PasskeyVaultPanel-header'
    ) as HTMLElement;
    const buttons = Array.from(header.querySelectorAll('button'));
    expect(buttons.map(button => button.title)).toEqual([
      'Add an entry',
      'Open authentication',
      'Lock the vault',
      'Filter entries',
      'Refresh',
      'Vault settings and security'
    ]);
  });

  it('draws the authentication button as an enabled, accessible shield with checkmark like the other header buttons', () => {
    const execute = jest.fn();
    const instance = panel(execute);
    const auth = instance.node.querySelector(
      'button[title="Open authentication"]'
    ) as HTMLButtonElement;
    const refresh = instance.node.querySelector(
      'button[title="Refresh"]'
    ) as HTMLButtonElement;
    expect(auth).not.toBeNull();
    expect(auth.getAttribute('aria-label')).toBe('Open authentication');
    expect(auth.title).toBe('Open authentication');
    expect(auth.disabled).toBe(false);
    expect(auth.hidden).toBe(false);
    expect(auth.style.display).toBe('');
    expect(auth.style.visibility).toBe('');
    expect(auth.className).toBe(refresh.className);
    expect(auth.className).toContain('jp-PasskeyVaultPanel-iconButton');
    const svg = auth.querySelector('svg')!;
    expect(svg.getAttribute('viewBox')).toBe('0 0 24 24');
    expect(svg.hasAttribute('stroke')).toBe(false);
    expect(svg.hasAttribute('stroke-width')).toBe(false);
    expect(svg.querySelector('circle')).toBeNull();
    const paths = svg.querySelectorAll('path');
    expect(paths).toHaveLength(1);
    const shield = paths[0];
    expect(shield.getAttribute('class')).toContain('jp-icon3');
    expect(shield.getAttribute('fill')).toBe('#616161');
    expect(shield.getAttribute('d')).toBe(
      'M12 1 3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z'
    );
    expect(baseCss).not.toContain('jp-PasskeyVaultPanel-authButton');
    auth.click();
    expect(execute).toHaveBeenCalledTimes(1);
    expect(execute).toHaveBeenCalledWith('passkey:auth-open');
  });

  it('stays enabled when the panel has no status yet', () => {
    const instance = panel();
    const auth = instance.node.querySelector(
      'button[title="Open authentication"]'
    ) as HTMLButtonElement;
    // The constructor renders with no status, as the panel does before its first read.
    expect(auth.disabled).toBe(false);
    expect(auth.hidden).toBe(false);
  });
});
