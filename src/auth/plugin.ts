import {
  JupyterFrontEnd,
  JupyterFrontEndPlugin
} from '@jupyterlab/application';

import { ICommandPalette } from '@jupyterlab/apputils';

import { URLExt } from '@jupyterlab/coreutils';

import { ITranslator } from '@jupyterlab/translation';

import { LabIcon } from '@jupyterlab/ui-components';

import { Message } from '@lumino/messaging';

import { Widget } from '@lumino/widgets';

import { setTranslator, trans } from '../trans';

export const AUTH_OPEN_COMMAND = 'passkey:auth-open';
export const AUTH_AWS_COMMAND = 'passkey:auth-aws';
export const AUTH_SAML_COMMAND = 'passkey:auth-saml';
export const AUTH_OAUTH_COMMAND = 'passkey:auth-oauth';
export const AUTH_WIDGET_ID = 'jp-passkey-auth';

export type AuthView = 'chooser' | 'aws' | 'saml' | 'oauth';

/** The AWS cube of the Authentication tab and the page's favicon. */
export const authIcon = new LabIcon({
  name: 'jupyterlab-vault-extension:auth',
  svgstr:
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><path fill="#ffb84d" d="M16 2.5 27.7 9.2 16 16 4.3 9.2z"/><path fill="#f90" d="M4.3 9.2 16 16v13.5L4.3 22.8z"/><path fill="#c76f00" d="M27.7 9.2 16 16v13.5l11.7-6.7z"/></svg>'
});

/** The same-origin Authentication page for one bridge view. */
export function authPageUrl(baseUrl: string, view: AuthView): string {
  const page = URLExt.join(
    baseUrl,
    'jupyterlab-vault-extension',
    'auth',
    'page'
  );
  return `${page}?view=${view}`;
}

/** The main-area Authentication tab: one iframe holding the bridge page. */
export class AuthenticationWidget extends Widget {
  constructor(options: { baseUrl: string; view?: AuthView }) {
    super();
    this._baseUrl = options.baseUrl;
    this.id = AUTH_WIDGET_ID;
    this.addClass('jp-PasskeyAuthPanel');
    this.title.label = trans.__('Authentication');
    this.title.caption = trans.__('Authentication');
    this.title.icon = authIcon;
    this.title.closable = true;
    this._frame = document.createElement('iframe');
    this._frame.className = 'jp-PasskeyAuthPanel-frame';
    this._frame.title = trans.__('Authentication');
    this._frame.setAttribute('aria-label', trans.__('Authentication'));
    this.node.appendChild(this._frame);
    this._view = options.view ?? 'chooser';
    this.setView(this._view);
  }

  /** The bridge view the tab shows last. */
  get view(): AuthView {
    return this._view;
  }

  /** Point the iframe at a view; the page can also switch views itself. */
  setView(view: AuthView): void {
    this._view = view;
    const url = authPageUrl(this._baseUrl, view);
    let current = '';
    try {
      current = this._frame.contentWindow?.location.href ?? '';
    } catch {
      current = '';
    }
    let absolute = url;
    try {
      absolute = new URL(url, location.href).href;
    } catch {
      absolute = url;
    }
    if (current !== absolute) {
      this._frame.src = url;
    }
  }

  protected onActivateRequest(msg: Message): void {
    this._frame.focus();
  }

  protected onCloseRequest(msg: Message): void {
    this.dispose();
  }

  dispose(): void {
    if (this.isDisposed) {
      return;
    }
    this._frame.remove();
    super.dispose();
  }

  private readonly _baseUrl: string;
  private readonly _frame: HTMLIFrameElement;
  private _view: AuthView;
}

export const authPlugin: JupyterFrontEndPlugin<void> = {
  id: '@stellarshenson/jupyterlab-vault-extension:auth',
  description:
    'The Authentication tab: the AWS bridge, the generic SAML bridge and the generic OAuth bridge',
  autoStart: true,
  optional: [ICommandPalette, ITranslator],
  activate: (
    app: JupyterFrontEnd,
    palette: ICommandPalette | null,
    translator: ITranslator | null
  ) => {
    setTranslator(translator);
    const baseUrl = app.serviceManager.serverSettings.baseUrl;
    let widget: AuthenticationWidget | null = null;
    const open = (view: AuthView): void => {
      if (!widget || widget.isDisposed) {
        const created = new AuthenticationWidget({ baseUrl, view });
        created.disposed.connect(() => {
          if (widget === created) {
            widget = null;
          }
        });
        widget = created;
        app.shell.add(created, 'main');
      } else {
        widget.setView(view);
      }
      app.shell.activateById(widget.id);
    };
    const add = (id: string, label: string, view: AuthView): void => {
      app.commands.addCommand(id, {
        label,
        describedBy: { args: { type: 'object', properties: {} } },
        execute: () => open(view)
      });
      if (palette) {
        palette.addItem({ command: id, category: trans.__('Authentication') });
      }
    };
    add(AUTH_OPEN_COMMAND, trans.__('Open authentication'), 'chooser');
    add(AUTH_AWS_COMMAND, trans.__('Open AWS bridge'), 'aws');
    add(AUTH_SAML_COMMAND, trans.__('Open SAML bridge'), 'saml');
    add(AUTH_OAUTH_COMMAND, trans.__('Open OAuth bridge'), 'oauth');
  }
};
