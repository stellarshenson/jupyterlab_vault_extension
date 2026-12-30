import { Notification } from '@jupyterlab/apputils';

import {
  addIcon,
  copyIcon,
  deleteIcon,
  editIcon,
  filterIcon,
  folderIcon,
  lockIcon,
  refreshIcon,
  settingsIcon,
  LabIcon,
  MenuSvg
} from '@jupyterlab/ui-components';

import { CommandRegistry } from '@lumino/commands';

import { Message } from '@lumino/messaging';

import { Widget } from '@lumino/widgets';

import { AUTH_OPEN_COMMAND } from '../auth/plugin';

import { writeClipboard } from '../copy';

import { askSecret } from '../passphrase';

import { mapCeremonyError } from '../passkey-util';

import { trans } from '../trans';

import {
  ICapabilities,
  IEntry,
  ISlot,
  IStatus,
  NO_CONNECTION,
  NoAnswer,
  VaultApi,
  VaultError
} from './api';

import {
  ADD_MFA,
  askNewPassword,
  askProof,
  askRevealProof,
  askUnlockCode,
  chooseEntryType,
  chooseFirstMethod,
  chooseUnlockMethod,
  confirmDelete,
  cookieExpired,
  editEntry,
  entryTypeLabel,
  expiredBadge,
  NEW_RECOVERY,
  registerMfa,
  registerWithProof,
  sentence,
  UnlockMethod,
  unlockWithPair,
  viewEntry
} from './dialogs';

import { SwipeReader } from './swipe';

import {
  describeFailure,
  ipAddressAdvice,
  isIpAddress,
  matchingSlots,
  pairSlot,
  passkeyAssertion,
  passkeyPrf,
  shareUnlock,
  unlockWithPasskey,
  Unused
} from './webauthn';

/** How often a visible panel re-reads the vault state. */
export const REFRESH_MS = 15000;

/** How long a success toast shows before it closes; its centre row goes too. */
export const SUCCESS_TOAST_MS = 3000;

/** Left out of the security view as detail; `vault status` still prints them. */
const CLI_ONLY: (keyof ICapabilities)[] = ['holder_ttl', 'container_isolated'];

/** What the body is drawn from: a change in any of it needs a full re-render. */
function shape(s: IStatus | null): string {
  return JSON.stringify([
    s?.initialized,
    s?.unlocked,
    // A passkey by its id; a typed slot, which has none, by its type, date and KDF.
    s?.slots.map(x => `${x.cred_id ?? `${x.type} ${x.created}`} ${x.kdf}`),
    s?.authenticator?.created,
    s?.settings,
    s?.rotation,
    s?.revision,
    s?.holder.name,
    s?.holder.capabilities,
    s?.holder.notice,
    s?.path
  ]);
}

/** A slot's creation time to the minute, so two passkeys added the same day differ. */
function addedAt(created: string | undefined): string {
  return `${(created ?? '').slice(0, 16).replace('T', ' ')} UTC`;
}

/**
 * The same time as two parts of a row's detail line, the day and the minute: the
 * line wraps between its parts, never inside one.
 */
function dayAndMinute(created: string | undefined): [string, string] {
  const [day, ...minute] = addedAt(created).split(' ');
  return [day, minute.join(' ')];
}

/**
 * When the unlock password and the authenticator app were added, or undefined with
 * neither. The two are added together; a vault written by 1.1.28 to 1.1.31 can hold
 * one without the other.
 */
function mfaAdded(s: IStatus): string | undefined {
  return (
    s.authenticator?.created ??
    s.slots.find(x => x.type === 'password')?.created
  );
}

/**
 * How many of the vault's typed slots use each key derivation. Passkey slots carry
 * no KDF and count in neither.
 */
function encryptionOf(slots: ISlot[]): string {
  const modern = slots.filter(x => x.kdf === 'argon2id').length;
  const legacy = slots.filter(x => x.kdf === 'scrypt').length;
  return `Argon2id (${modern}), scrypt (${legacy})`;
}

export function formatRemaining(seconds: number): string {
  if (seconds < 60) {
    return `${Math.ceil(seconds)}s`;
  }
  // Rounded up: a vault that is still unlocked never reads "0m left".
  const minutes = Math.ceil(seconds / 60);
  const h = Math.floor(minutes / 60);
  return h > 0 ? `${h}h ${minutes % 60}m` : `${minutes}m`;
}

/**
 * How long ago `stamp` was, with the thresholds and labels of the AI sessions
 * panel; "never" when the entry carries no usable stamp.
 */
export function formatAgo(stamp?: string): string {
  const at = stamp ? Date.parse(stamp) : NaN;
  if (!Number.isFinite(at)) {
    return 'never';
  }
  const age = Date.now() - at;
  if (age < 60_000) {
    return 'now';
  }
  if (age < 3_600_000) {
    return `${Math.floor(age / 60_000)}m ago`;
  }
  if (age < 86_400_000) {
    return `${Math.floor(age / 3_600_000)}h ago`;
  }
  if (age < 30 * 86_400_000) {
    return `${Math.floor(age / 86_400_000)}d ago`;
  }
  if (age < 365 * 86_400_000) {
    return `${Math.floor(age / (30 * 86_400_000))}mo ago`;
  }
  return `${Math.floor(age / (365 * 86_400_000))}y ago`;
}

/** An entry row's tooltip: the name, the type, then each field and time that is set, and Last used always (never when unused); never the password. */
export function entryTooltip(e: IEntry): string {
  return [
    e.name,
    `Type: ${entryTypeLabel(e.type)}`,
    e.username && `Username: ${e.username}`,
    e.url && `URL: ${e.url}`,
    e.category && `Category: ${e.category}`,
    `Last used: ${formatAgo(e.used)}`,
    e.updated && `Updated: ${formatAgo(e.updated)}`,
    e.created && `Created: ${formatAgo(e.created)}`
  ]
    .filter(Boolean)
    .join('\n');
}

/** An unlock duration in hours and minutes, a zero part left out: 4h, 1h 30m, 45m. */
export function formatMinutes(minutes: number): string {
  const h = Math.floor(minutes / 60);
  const m = minutes % 60;
  return [h ? `${h}h` : '', m ? `${m}m` : ''].filter(Boolean).join(' ');
}

/** An unlock duration in seconds: seconds below a minute, then hours and minutes. */
export function formatSeconds(seconds: number): string {
  return seconds < 60 ? `${seconds}s` : formatMinutes(seconds / 60);
}

export interface IVaultPanelOptions {
  api: VaultApi;
  /** Opens the Settings Editor at the vault settings. */
  openSettings: () => void;
  /** Runs an extension command by id; the authentication button opens the Authentication tab. */
  execute?: (command: string) => unknown;
  /** The hostname passkeys are matched against; the tab's own by default. */
  host?: string;
  /** Called with each state the panel reads and the time that read began. */
  onRead?: (status: IStatus, since: number) => void;
}

/** The banner's 'First confirm' hint (`_sayProofFirst`). */
type Message_ = { text: string } | null;

/** How long an armed two-step button ignores clicks: a double-click never confirms. */
export const ARM_DELAY_MS = 500;

/** An armed two-step button lapses this long after arming: always 5 s. */
export const ARM_LAPSE_MS = 5000;

/** The Lock icon's title at rest, its focus key and its key in the two-step state. */
const LOCK = 'Lock the vault';

/** The armed Lock icon's title, which the status row shows too. */
const LOCK_AGAIN = 'Press again to lock the vault';

/**
 * An action whose request got no answer, or got a refusal while its final read
 * failed: it may have landed. The vault's state shows whether it did.
 */
const NOT_CONFIRMED = 'Not confirmed - no server answer; wait for the panel';

/** The same for a named action whose outcome the vault's state does not show. */
const AGAIN = 'not confirmed - retry when the server answers';

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  node.className = className;
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

const C = 'jp-PasskeyVaultPanel';

/**
 * The sidebar tab icon while a vault exists: the lock of `lockIcon` in the colour
 * class of the other sidebar icons. `lockIcon` is one shade dimmer (`jp-icon4`),
 * which reads as inactive, and stays the tab icon while there is no vault.
 * It is also the Settings Editor icon, which schema/vault.json names, so the two
 * names stay equal.
 */
const vaultIcon = new LabIcon({
  name: 'jupyterlab-vault-extension:vault',
  svgstr:
    '<svg xmlns="http://www.w3.org/2000/svg" width="16" viewBox="0 0 24 23"><path class="jp-icon3" fill="#616161" d="M12 17a2 2 0 0 0 2-2 2 2 0 0 0-2-2 2 2 0 0 0-2 2 2 2 0 0 0 2 2m6-9a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V10a2 2 0 0 1 2-2h1V6a5 5 0 0 1 5-5 5 5 0 0 1 5 5v2zm-6-5a3 3 0 0 0-3 3v2h6V6a3 3 0 0 0-3-3"/></svg>'
});

/** The shield with checkmark of the header's Open authentication button. */
const authShieldIcon = new LabIcon({
  name: 'jupyterlab-vault-extension:auth-shield',
  svgstr:
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path class="jp-icon3" fill="#616161" d="M12 1 3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-2 16-4-4 1.41-1.41L10 14.17l6.59-6.59L18 9l-8 8z"/></svg>'
});

/**
 * The harmonica's values, from the design system's Harmonica navigation chapter.
 * The wheel event that brings the pull to the give length folds the section;
 * the give length is 48px, or half the open list's base below 88px, never under 3px.
 */
const EXPAND_STEP = 160; // px of free space one wheel event may take
const GIVE_PX = 48; // the pull that folds a list at 88px or more
const GIVE_BASE_PX = 88; // below this the give length is half the base
const PULL_RELEASE_MS = 160; // idle before the spring starts
const SPRING_MS = 260; // the spring settles by this time
const FOLD_MS = 400; // the fold from one category to the next
const GLIDE_TAU_MS = 325; // the glide's time constant, as JavaScript kinetic scrolling uses
const COAST_STOP_MS = 50; // ms: a glide with no let-go event for this long stops

/** One category of the main list: its band, and the viewport that scrolls its rows. */
interface ICategory {
  category: string; // in lower case: letter case does not tell two categories apart
  section: HTMLDivElement;
  header: HTMLButtonElement;
  caret: HTMLSpanElement;
  viewport: HTMLDivElement;
}

/** The scroll positions a redraw keeps: the body's, the list's and each section's. */
interface IScrollTops {
  body: number;
  list: number;
  sections: Map<string, number>;
}

/**
 * Chrome clicks a button at each repeated keydown of a held Enter. Prevented, one held
 * key is one press of a two-step control, not the second one.
 */
function ignoreHeldEnter(button: HTMLButtonElement): void {
  button.addEventListener('keydown', event => {
    if (event.repeat && event.key === 'Enter') {
      event.preventDefault();
    }
  });
}

/**
 * A path as one element per part, each ending in its slash, so that the line breaks
 * after a slash: a hyphen at a line end would read as a hyphenation mark, not as part
 * of the name.
 */
function pathValue(path: string): HTMLElement {
  const value = el('span', `${C}-pathValue`);
  path.split('/').forEach((part, i, parts) => {
    value.append(el('span', '', i < parts.length - 1 ? `${part}/` : part));
  });
  return value;
}

/**
 * Raise a success toast in this tab only, transient: closing it, by its 3 s autoClose
 * or by the user, leaves no row in the notification centre. Not the notifications
 * extension's ingest, which shows every post in every open tab of the server and
 * queues it for a tab opened later. JupyterLab keeps a closed toast's row, so the row
 * goes when the toast's element, whose id is the notification's, leaves the page. No
 * toast shows while the centre is open or in do-not-disturb mode; the open centre then
 * removes the row, as the ingest's transient rows are removed.
 */
export function raiseSuccessToast(message: string): void {
  const id = Notification.emit(message, 'success', {
    autoClose: SUCCESS_TOAST_MS
  });
  let shown = false;
  const observer = new MutationObserver(() => {
    if (document.getElementById(id)) {
      shown = true;
    } else if (shown || document.querySelector('.jp-Notification-Center')) {
      cleanup();
    }
  });
  const cleanup = () => {
    window.clearTimeout(timer);
    observer.disconnect();
    Notification.dismiss(id);
  };
  // A toast the page never showed, held out by do-not-disturb, still gets its row.
  const timer = window.setTimeout(cleanup, SUCCESS_TOAST_MS + 1000);
  observer.observe(document.body, { childList: true, subtree: true });
}

/** The vault sidebar panel: create, unlock, browse and manage the vault. */
export class VaultPanel extends Widget {
  constructor(options: IVaultPanelOptions) {
    super();
    this._api = options.api;
    this._openSettings = options.openSettings;
    this._execute = options.execute;
    this._host = options.host ?? location.hostname;
    this._onRead = options.onRead;

    this.id = 'jp-passkey-vault';
    this.addClass(C);
    this.title.icon = lockIcon;
    this.title.caption = trans.__('Vault');

    const header = el('div', `${C}-header`);
    header.appendChild(el('span', `${C}-headerTitle`, 'Vault'));
    this._addButton = this._iconButton(addIcon, 'Add an entry', () =>
      this._add()
    );
    // Same paint as the other header icons: jp-icon3 with fill #616161.
    this._authButton = this._iconButton(
      authShieldIcon,
      'Open authentication',
      () => {
        void this._execute?.(AUTH_OPEN_COMMAND);
      }
    );
    this._lockButton = this._iconButton(lockIcon, LOCK, () => {
      // A press while a lock runs is ignored (`_lock`): it arms nothing either.
      if (!this._locking) {
        this._pressTwice(LOCK, () => this._lock());
      }
    });
    ignoreHeldEnter(this._lockButton);
    this._filterButton = this._iconButton(filterIcon, 'Filter entries', () =>
      this._toggleFilter()
    );
    this._refreshButton = this._iconButton(refreshIcon, 'Refresh', () =>
      this.refresh()
    );
    this._cogButton = this._iconButton(
      settingsIcon,
      'Vault settings and security',
      () => {
        this._view = this._view === 'settings' ? 'main' : 'settings';
        this._disarm();
        this._render();
      }
    );
    header.append(
      this._addButton,
      this._authButton,
      this._lockButton,
      this._filterButton,
      this._refreshButton,
      this._cogButton
    );

    this._strip = el('div', `${C}-connection`);
    this._strip.setAttribute('role', 'status');
    this._strip.hidden = true;
    this._statusLine = el('div', `${C}-status`);
    this._banner = el('div', `${C}-banner`);
    this._banner.setAttribute('role', 'status');
    this._body = el('div', `${C}-body`);
    // The status row's padding is measured from this probe, in every view.
    this._gutterProbe = el('div', `${C}-gutterProbe`);
    this._gutterProbe.setAttribute('aria-hidden', 'true');

    this._filter = el('input', `${C}-filterInput`);
    this._filter.type = 'search';
    this._filter.placeholder = trans.__('Filter entries...');
    this._filter.setAttribute(
      'aria-label',
      trans.__('Filter by name, username or URL')
    );
    this._filter.dataset.focusKey = 'filter';
    this._filter.addEventListener('input', () => this._renderList());
    this._list = el('div', `${C}-list`);

    // The banner is below the body: a line that appears or expires shrinks the body
    // from the bottom and never moves the entries under the pointer. The strip for a
    // lost connection is the one exception (ACC-PANEL-454-CONN-PLACE).
    this.node.append(
      header,
      this._strip,
      this._statusLine,
      this._body,
      this._gutterProbe,
      this._banner
    );
    // The harmonica's gesture is global: the wheel anywhere over the panel drives the
    // category in focus, never the one under the pointer.
    this.node.addEventListener('wheel', this._onWheel, { passive: false });
    // A closing popup gives focus back to its row by script, from no element, and Chrome
    // marks that focus :focus-visible after any key press in the popup (Escape, a typed
    // proof). The row a mouse click opened keeps no outline until focus comes from an
    // element (Tab, a click) or a press lands in the panel, after which Chrome marks
    // focus by itself. A row's click sets the class again after its own press.
    this.node.addEventListener('focusin', event => {
      if (event.relatedTarget !== null) {
        this.node.classList.remove('jp-mod-mouseOpened');
      }
    });
    this.node.addEventListener('pointerdown', () => {
      this.node.classList.remove('jp-mod-mouseOpened');
      this._coastDone = true;
      // With no fold and no pull, the frame that runs is a glide's.
      if (!this._folding && this._pull.from === -1) {
        this._stopSpring();
      }
    });
    this._contextMenu = this._rowMenu();
    // A closing menu removes its focused item from the page: the row that opened it
    // takes focus back, as the category menu returns focus to its toggle.
    this._contextMenu.aboutToClose.connect(() => {
      this._clearMenuTarget();
      if (this._menuEntryName !== null) {
        this._restoreFocus(`row:${this._menuEntryName}`);
      }
    });
    this._render();
  }

  /** Re-read the state and, when unlocked, the entry list. */
  async refresh(): Promise<void> {
    const since = Date.now();
    const read = ++this._reads;
    try {
      this._status = await this._api.status();
      this._answered = Math.max(this._answered, read);
      this._readAt = Date.now();
      this._onRead?.(this._status, since);
      this._entries = this._status.unlocked ? await this._api.entries() : [];
      this._entriesRead = true;
      this._readError = null;
    } catch (e) {
      if (e instanceof VaultError && e.status === 423 && this._status) {
        // Both reads answered; the vault locked between them.
        this._status = { ...this._status, unlocked: false, remaining: null };
        this._readError = null;
        this._entries = [];
        this._entriesRead = false;
      } else {
        // The last entries stay drawn. A failure older than the newest answer shows no
        // line; the next poll reads the entries again all the same.
        this._failed(e, read);
        this._entriesRead = false;
      }
    }
    if (this._busy) {
      // An action runs, maybe behind a dialog: a redraw now would replace the element
      // the dialog returns focus to. The action redraws when it ends (`_act`).
      this._renderStatus();
    } else if (this._gestureRunning()) {
      // A swipe owns the viewports: new ones would drop its scroll and stop the
      // animation. Read now, redraw when the gesture stops (`_flushRedraw`).
      this._redrawPending = true;
      this._renderStatus();
    } else {
      const coastDone = this._coastDone;
      this._render();
      // A swipe may sit between its events: a redraw is no press, so the swipe keeps
      // its coast-out and the glide its lift will start.
      this._coastDone = coastDone;
    }
  }

  protected onAfterShow(msg: Message): void {
    void this.refresh();
    this._stopTimer();
    this._timer = window.setInterval(() => void this._tick(), REFRESH_MS);
    document.addEventListener('visibilitychange', this._onVisibility);
  }

  protected onBeforeHide(msg: Message): void {
    this._stopTimer();
    this._stopHarmonica();
    this._clearContinuation();
    this._disarm();
    // A panel shown again starts in its main view, not in the settings it was left in.
    if (this._view === 'settings') {
      this._view = 'main';
      // An action that runs redraws when it ends (`_act`).
      if (!this._busy) {
        this._render();
      }
    }
  }

  /** Moved to the other sidebar, the panel is detached with no hide message. */
  protected onBeforeDetach(msg: Message): void {
    this._stopTimer();
    this._stopHarmonica();
    this._clearContinuation();
    this._disarm();
  }

  /** A splitter drag changes the free space and the scrollbar without a render. */
  protected onResize(msg: Widget.ResizeMessage): void {
    if (this._sections.length > 0) {
      this._stopHarmonica();
      this._layoutHeights();
    } else {
      this._syncGutter();
    }
  }

  // -- state reads ----------------------------------------------------------

  /** Read the state as the panel's own poll does, with the panel shown or hidden. */
  poll(): Promise<void> {
    return this._tick();
  }

  private async _tick(): Promise<void> {
    if (document.hidden) {
      // A hidden tab reads nothing, as JupyterLab's own polls do: the panel adds no
      // traffic through JupyterHub's proxy from a background tab.
      return;
    }
    if (this._busy) {
      // The action reads and redraws when it ends. A read now could write an older
      // status back, or take the action's change for one made elsewhere; the age
      // repaint sends no request and rebuilds nothing the open form depends on.
      this._renderStatus();
      this._redrawAges();
      return;
    }
    // A read held back by a gesture draws now, once no gesture is running.
    this._flushRedraw();
    const before = shape(this._status);
    const since = Date.now();
    const read = ++this._reads;
    try {
      this._status = await this._api.status();
      this._answered = Math.max(this._answered, read);
      this._readAt = Date.now();
      this._onRead?.(this._status, since);
      if (this._busy) {
        // An action began during the read: it reads and redraws when it ends.
        this._renderStatus();
        return;
      }
    } catch (e) {
      // A failed read: the local countdown still runs out on time. The next answer reads
      // everything again (below), which clears the line.
      this._failed(e, read);
      this._renderStatus();
      this._renderBanner();
      return;
    }
    if (shape(this._status) !== before) {
      await this.refresh();
      return;
    }
    if (this._readError || !this._entriesRead) {
      // The last read or entry list failed: try again now the server answers.
      await this.refresh();
      return;
    }
    this._renderStatus();
    this._renderBanner();
    // The ages stay true between reads. No `_render`: it rebuilds the body, and a
    // filter being typed would lose its focus and caret.
    if (this._status?.unlocked && this._view === 'main') {
      this._redrawAges();
    }
  }

  /**
   * Keep why read number `read` failed, unless a newer read was answered since: its
   * answer stands. A refusal is an answer too.
   */
  private _failed(e: unknown, read: number): void {
    if (read < this._answered) {
      return;
    }
    if (!(e instanceof NoAnswer)) {
      this._answered = read;
    }
    this._readError = describeFailure(e);
  }

  /** Redraw each rendered row's age from the entries last read. */
  private _redrawAges(): void {
    const rows = Array.from(
      this._body.querySelectorAll<HTMLElement>(`.${C}-rowLine`)
    );
    for (const line of rows) {
      const key = line.dataset.focusKey ?? '';
      const name = key.startsWith('row:') ? key.slice('row:'.length) : '';
      const entry = this._entries.find(e => e.name === name);
      if (entry) {
        this._paintAge(entry, line);
      }
    }
  }

  /**
   * Said during a proof's passkey request, which the browser shows as a sign-in: the
   * user would otherwise expect to create the new passkey there. Cleared once the
   * proof is in (`clearLine`).
   */
  private _sayProofFirst(s: IStatus): void {
    if (matchingSlots(s.slots, this._host).length > 0) {
      this._message = { text: 'First confirm with a passkey you already have' };
      this._renderBanner();
    }
  }

  /**
   * Clear the banner's line: the proof is in, or a step was done in this tab outside
   * the panel (a CLI's unlock or new passkey) - an action in this tab, which clears
   * the line and the failure notification as the panel's own next action does.
   */
  clearLine(): void {
    this._message = null;
    this._dismissFailure();
    this._renderBanner();
  }

  /**
   * Report a failure as a notification with no timeout, in place of the panel's last
   * one: amber (`warn`) or red. A line in the panel would follow the user into every
   * view; the user dismisses a notification, and the next action does. Public for the
   * refusal of a Password and passkey unlock a CLI raises in this tab, which the CLI
   * may no longer wait for.
   */
  fail(text: string, warn: boolean): void {
    this._dismissFailure();
    this._failure = (warn ? Notification.warning : Notification.error)(text, {
      autoClose: false
    });
  }

  private _dismissFailure(): void {
    if (this._failure !== null) {
      Notification.dismiss(this._failure);
      this._failure = null;
    }
  }

  private _remaining(): number | null {
    const s = this._status;
    const total = s?.remaining_seconds ?? s?.remaining;
    if (!s || !s.unlocked || total === null || total === undefined) {
      return null;
    }
    return total - (Date.now() - this._readAt) / 1000;
  }

  private _stopTimer(): void {
    if (this._timer !== null) {
      window.clearInterval(this._timer);
      this._timer = null;
    }
    this._stopExpiry();
    document.removeEventListener('visibilitychange', this._onVisibility);
  }

  private _stopExpiry(): void {
    if (this._expiryTimer !== null) {
      window.clearTimeout(this._expiryTimer);
      this._expiryTimer = null;
    }
  }

  /** The tab shown again: read at once, not up to 15 s later (`_tick` skips a hide). */
  private readonly _onVisibility = (): void => void this._tick();

  // -- actions --------------------------------------------------------------

  /**
   * Run an action, re-read, then report the outcome. Success raises `done`, or `done`
   * of what the action resolved to, with `raiseSuccessToast`, as the unlock does; an
   * action that resolves to `false` was cancelled, and reports nothing. A
   * failure is a notification (`fail`), amber for a passkey the browser made but the
   * vault did not take and for a dismissed passkey prompt (the user's choice), red
   * otherwise. `unconfirmed` is its text when the request may have landed. One at a
   * time: a second click while one runs is ignored - a second WebAuthn request would
   * fail and report an error over the first one's success. The Lock is the exception:
   * `_lock` holds a Lock press until the running action ends.
   */
  private _act(
    action: () => Promise<unknown>,
    done?: string | ((result: unknown) => string),
    unconfirmed = NOT_CONFIRMED
  ): Promise<void> {
    if (this._busy) {
      return Promise.resolve();
    }
    this._busy = true;
    this._running = this._run(action, done, unconfirmed);
    return this._running;
  }

  /**
   * Lock now, or after the action already running: a Lock press is never dropped. A
   * second press while a lock runs is ignored, as any action's second press is.
   */
  private async _lock(): Promise<void> {
    while (this._busy) {
      if (this._locking) {
        return;
      }
      await this._running;
    }
    this._locking = true;
    try {
      await this._act(() => this._api.lock());
    } finally {
      this._locking = false;
    }
  }

  private async _run(
    action: () => Promise<unknown>,
    done?: string | ((result: unknown) => string),
    unconfirmed = NOT_CONFIRMED
  ): Promise<void> {
    this.node.classList.add('jp-mod-busy');
    this.node.setAttribute('aria-busy', 'true');
    this._message = null;
    this._dismissFailure();
    this._disarm();
    let unanswered = false;
    let answered = false;
    let failure: { text: string; warn: boolean } | null = null;
    let success: string | null = null;
    try {
      const result = await action();
      if (result !== false && done) {
        success = typeof done === 'string' ? done : done(result);
      }
    } catch (e) {
      // A proof that fails leaves its hint (`_sayProofFirst`) with no request running.
      this._message = null;
      unanswered = e instanceof NoAnswer && e.mayHaveLanded;
      answered = e instanceof VaultError && e.status > 0;
      failure = {
        text: e instanceof VaultError ? e.short : describeFailure(e),
        warn: e instanceof Unused || mapCeremonyError(e) === 'not-allowed'
      };
    }
    try {
      // Read the new state while still busy: a tick in between would take the
      // action's own change for one made elsewhere.
      await this.refresh();
      if (failure && (unanswered || (answered && this._readError !== null))) {
        // No answer came, or an answer came (maybe not the vault's: a proxy page) while
        // the server could not be read after it: the request may have landed. A failed
        // read's own line says why. A refusal made in the page never left it.
        failure.text = unconfirmed;
      }
    } finally {
      this._busy = false;
      this.node.classList.remove('jp-mod-busy');
      this.node.removeAttribute('aria-busy');
      this._render();
      if (failure) {
        this.fail(sentence(failure.text), failure.warn);
      }
      if (success) {
        raiseSuccessToast(success);
      }
    }
  }

  private _create(s: IStatus): Promise<void> {
    return this._act(
      async () => {
        const { accepted, value } = await askSecret(
          NEW_RECOVERY,
          2,
          'Create vault'
        );
        if (!accepted || value === null) {
          return false;
        }
        try {
          await this._api.init(value);
        } catch (e) {
          // A lost answer: the vault may have been written all the same. A read
          // settles it, and a vault that exists goes on to the choice of a method.
          const read =
            e instanceof NoAnswer && e.mayHaveLanded
              ? await this._api.status().catch(() => null)
              : null;
          if (!read?.initialized) {
            throw e;
          }
        }
        await chooseFirstMethod(
          this._api,
          value,
          s.settings.password_min_length,
          this._host
        );
      },
      'Vault created',
      // Its state shows whether it landed: no advice to create again.
      'Vault creation not confirmed - the server stopped answering'
    );
  }

  private _unlockPasskey(): Promise<void> {
    return this._act(async () => {
      // A stale locked view: the vault opened since it rendered, so the press reads
      // the state and asks nothing. The fresh status drives the passkey.
      const status = await this._api.status();
      if (status.unlocked) {
        return;
      }
      await shareUnlock(() =>
        unlockWithPasskey(
          this._api,
          status,
          this._host,
          this._api.unlockSeconds
        )
      );
    });
  }

  /**
   * Unlock with the unlock password and a code of the authenticator app: the two are
   * one unlock method. The code is asked last, because it stays right for less than
   * a minute.
   */
  private _unlockPassword(): Promise<void> {
    return this._act(async () => {
      const status = await this._api.status();
      if (status.unlocked) {
        return;
      }
      const { accepted, value } = await askSecret(
        'Enter the unlock password',
        1,
        'Unlock vault'
      );
      if (!accepted || value === null) {
        return;
      }
      // A vault written by 1.1.28 to 1.1.31 can hold a password and no app.
      const code = status.authenticator ? await askUnlockCode() : undefined;
      if (code !== null) {
        await this._api.unlockPassword(value, code, this._api.unlockSeconds);
      }
    });
  }

  /** Unlock with Password and passkey: the password, then the passkey. */
  private _unlockPair(slot: ISlot): Promise<void> {
    return this._act(async () => {
      const status = await this._api.status();
      if (status.unlocked) {
        return;
      }
      await unlockWithPair(
        this._api,
        pairSlot(status.slots) ?? slot,
        this._api.unlockSeconds
      );
    });
  }

  /**
   * Add an unlock method: the user chooses it, then that method's own steps run.
   * The choice is made before the panel is busy, so backing out leaves no line.
   */
  private async _addMethod(s: IStatus): Promise<void> {
    if (this._busy) {
      return;
    }
    const mfa = mfaAdded(s);
    const kind = await chooseUnlockMethod({
      passkey: isIpAddress(this._host)
        ? { unavailable: sentence(ipAddressAdvice(s.slots)) }
        : {},
      mfa: mfa
        ? { unavailable: `Added ${addedAt(mfa)}. Remove it to add another.` }
        : {}
    });
    if (kind === 'passkey') {
      await this._addPasskey(s);
    } else if (kind === 'mfa') {
      await this._addMfa(s);
    }
  }

  private _addPasskey(s: IStatus): Promise<void> {
    return this._act(
      async () => {
        this._sayProofFirst(s);
        const proof = await askProof(
          this._api,
          s,
          this._host,
          'Add passkey',
          true
        );
        this.clearLine();
        return (
          proof !== null && registerWithProof(this._api, proof, '', this._host)
        );
      },
      // A passkey with no PRF is stored as Password and passkey.
      stored =>
        stored === 'password-passkey'
          ? 'Password and passkey added'
          : 'Passkey added',
      // Only a failed read before the browser's `create` reaches this text, so no
      // passkey was made and a retry cannot add a second one.
      `Passkey add ${AGAIN}`
    );
  }

  /**
   * Add the unlock password and the authenticator app, which are one unlock method:
   * the password, then a proof, then the app. The app's code is typed last,
   * because the request checks it and a code stays right for less than a minute.
   */
  private _addMfa(s: IStatus): Promise<void> {
    return this._act(
      async () => {
        const password = await askNewPassword(s.settings.password_min_length);
        if (password === null) {
          return false;
        }
        this._sayProofFirst(s);
        const proof = await askProof(this._api, s, this._host, ADD_MFA, true);
        this.clearLine();
        return (
          proof !== null &&
          registerMfa(this._api, password, proof, this._host, ADD_MFA)
        );
      },
      'Password and authenticator app added',
      `Password and app add ${AGAIN}`
    );
  }

  private _changeRecovery(s: IStatus): Promise<void> {
    return this._act(
      async () => {
        this._sayProofFirst(s);
        const proof = await askProof(
          this._api,
          s,
          this._host,
          'Change recovery passphrase',
          true
        );
        this.clearLine();
        if (proof === null) {
          return false;
        }
        const { accepted, value } = await askSecret(
          'Enter the new recovery passphrase, and store it offline',
          2,
          'Change recovery passphrase'
        );
        if (!accepted || value === null) {
          return false;
        }
        await this._api.replaceRecovery(value, proof);
      },
      'Recovery passphrase changed',
      `Recovery change ${AGAIN}`
    );
  }

  /**
   * Rotate the data key: the entries and the authenticator secret are re-sealed under
   * a new key. The proof is a passkey or the recovery passphrase; a code alone holds
   * no key, so none is offered. The vault must be unlocked.
   */
  private _rotate(s: IStatus): Promise<void> {
    return this._act(
      async () => {
        this._sayProofFirst(s);
        const proof = await askProof(
          this._api,
          s,
          this._host,
          'Rotate data key',
          false
        );
        this.clearLine();
        if (proof === null) {
          return false;
        }
        await this._api.rotate(proof);
      },
      'Data key rotated',
      `Key rotation ${AGAIN}`
    );
  }

  private _unlockRecovery(): Promise<void> {
    return this._act(async () => {
      const status = await this._api.status();
      if (status.unlocked) {
        return;
      }
      const { accepted, value } = await askSecret(
        'Enter the recovery passphrase',
        1,
        'Unlock vault'
      );
      if (accepted && value !== null) {
        await this._api.unlockRecovery(value, this._api.unlockSeconds);
      }
    });
  }

  /**
   * Add an entry: the user chooses its kind, then fills its form. The choice is made
   * before the panel is busy, so backing out leaves no line.
   */
  private async _add(): Promise<void> {
    if (this._busy || this._lockedMeanwhile()) {
      return;
    }
    const type = await chooseEntryType();
    if (type === null) {
      return;
    }
    return this._act(async () => {
      const value = await editEntry(
        () => this._api.generate(),
        undefined,
        this._entries.map(e => e.name),
        [...this._spellings().values()],
        type === 'cookies' ? this._parse : undefined
      );
      if (value) {
        const { name, ...fields } = value;
        await this._api.add(name, fields);
        // The new row shows whatever the filter was.
        this._filter.value = '';
      }
    });
  }

  private _edit(entry: IEntry): Promise<void> {
    return this._act(
      async () => {
        // Only the fields the form changed (see editEntry): a field changed elsewhere
        // meanwhile stays.
        const value = await editEntry(
          () => this._api.generate(),
          entry,
          this._entries.map(e => e.name).filter(n => n !== entry.name),
          [...this._spellings().values()],
          entry.type === 'cookies' ? this._parse : undefined
        );
        if (value) {
          const { name, ...changed } = value;
          // The rename first: a name taken meanwhile is refused before any field is
          // written, and the fields are then written under the new name.
          if (name !== entry.name) {
            await this._api.rename(entry.name, name);
            // The focused row is drawn again under the new name: its key follows, so
            // focus lands on the renamed row. A focus elsewhere stays where it is.
            if (this._focusKey() === `row:${entry.name}`) {
              (document.activeElement as HTMLElement).dataset.focusKey =
                `row:${name}`;
            }
            this._filter.value = '';
          }
          if (Object.keys(changed).length > 0) {
            await this._api.edit(name, changed);
            // The saved row shows whatever the filter was.
            this._filter.value = '';
          }
        }
      },
      undefined,
      `Change to ${entry.name} ${AGAIN}`
    );
  }

  private _delete(entry: IEntry): Promise<void> {
    return this._act(async () => {
      if (!(await confirmDelete(entry.name))) {
        return false;
      }
      await this._api.remove(entry.name);
    });
  }

  /**
   * Copy the whole entry as indented JSON, under the eye's proof rules: none in
   * this tab's reveal window, otherwise a passkey and then a typed proof. A
   * cancelled proof copies nothing. A refused clipboard write leaves its own
   * recovery notification and resolves false, so no success toast contradicts it.
   */
  private _copy(entry: IEntry): Promise<void> {
    return this._act(async () => {
      // Only the unlocked view offers the menu, and it renders from a status read.
      const proof = await askRevealProof(
        this._api,
        this._status as IStatus,
        this._host,
        'Copy JSON'
      );
      if (proof === null) {
        return false;
      }
      const data = await this._api.exportEntry(entry.name, proof);
      return writeClipboard(JSON.stringify(data, null, 2), entry.name);
    }, `Copied ${entry.name}`);
  }

  /** The entry's popup, then the Edit or Delete chosen there. */
  private async _open(entry: IEntry): Promise<void> {
    // The popup opens only in the unlocked view, which renders from a status read.
    const status = this._status as IStatus;
    const choice = await viewEntry(entry, {
      proven: () => this._api.proven,
      passkey: async () => {
        const pair =
          matchingSlots(status.slots, this._host).length === 0
            ? pairSlot(status.slots)
            : undefined;
        if (pair) {
          // No dialog for the click: a failure opens the row of typed proofs.
          return {
            assertion: await passkeyAssertion(pair, await this._api.challenge())
          };
        }
        const { credId, prf } = await passkeyPrf(status, this._host);
        return { cred_id: credId, prf };
      },
      reveal: async proof => {
        const value = await this._api.revealPassword(entry.name, proof);
        // The server stamped the use: read the row again behind the open popup.
        void this.refresh();
        return value;
      },
      typed: [
        ...(status.authenticator ? (['code'] as const) : []),
        ...(status.slots.some(x => x.type === 'password')
          ? (['password'] as const)
          : []),
        'passphrase'
      ]
    });
    // Back to the row (a redraw meanwhile keeps its focus key), the filter when the
    // entry is gone, Refresh when the list is: a form opened next returns focus there.
    this._restoreFocus(`row:${entry.name}`);
    if (choice === null || this._lockedMeanwhile()) {
      return;
    }
    // The entry as last read: it may have changed while the popup was open.
    const current = this._entries.find(e => e.name === entry.name);
    if (!current && this._entriesRead) {
      this.fail(`${entry.name} was deleted.`, true);
      this._render();
      return;
    }
    if (choice === 'edit') {
      await this._edit(current ?? entry);
    } else if (choice === 'delete') {
      await this._delete(entry);
    }
  }

  /**
   * True when the unlock ran out since the last read - the popup was open, or the
   * 15 s read has not come yet. The panel then draws the locked view, with its
   * unlock, and says so, in place of a form that could not save.
   */
  private _lockedMeanwhile(): boolean {
    if ((this._remaining() ?? 0) > 0) {
      return false;
    }
    this.fail('Vault locked - unlock and retry.', true);
    this._render();
    return true;
  }

  /**
   * Show or hide the filter field, as the filter button of the AI assistants panels
   * does. Hiding clears the filter, so no filter the user cannot see narrows the rows.
   */
  private _toggleFilter(): void {
    this._filterShown = !this._filterShown;
    if (!this._filterShown) {
      this._filter.value = '';
    }
    this._render();
    if (this._filterShown) {
      this._filter.focus();
    }
  }

  /**
   * A click on a two-step control: the first arms it, the second acts. Clicks within
   * ARM_DELAY_MS of arming are ignored, so a double-click never confirms; the arm
   * lapses ARM_LAPSE_MS after arming, so a forgotten arm never acts. The control's
   * button takes `ignoreHeldEnter`, so one held key never confirms.
   */
  private _pressTwice(key: string, action: () => Promise<void>): void {
    if (this._armed === key) {
      if (Date.now() - this._armedAt >= ARM_DELAY_MS) {
        this._disarm();
        void action();
      }
      return;
    }
    // The Lock icon is drawn alone (`_renderLock`): a redraw of the body would close an
    // open row menu, stop a swipe, or replace what a dialog returns focus to.
    const inBody = key !== LOCK;
    const redraw = inBody || this._armed !== null;
    this._disarm();
    this._armed = key;
    this._armedAt = Date.now();
    this._armTimer = window.setTimeout(() => {
      this._disarm();
      if (inBody) {
        this._render();
      }
    }, ARM_LAPSE_MS);
    if (redraw) {
      this._render();
    } else {
      this._renderLock();
    }
  }

  /** A two-step button (`_pressTwice`), which reads Confirm while it is armed. */
  private _twoStep(
    key: string,
    label: string,
    action: () => Promise<void>
  ): HTMLButtonElement {
    const armed = this._armed === key;
    const button = this._button(
      armed ? 'Confirm' : label,
      () => this._pressTwice(key, action),
      false,
      key
    );
    ignoreHeldEnter(button);
    button.classList.add('jp-mod-warn');
    if (armed) {
      button.classList.add('jp-mod-confirm');
    }
    return button;
  }

  /** Disarm a two-step control and stop its lapse. */
  private _disarm(): void {
    if (this._armTimer !== null) {
      window.clearTimeout(this._armTimer);
      this._armTimer = null;
    }
    this._armed = null;
    this._armedAt = 0;
    this._renderLock();
  }

  // -- rendering ------------------------------------------------------------

  private _render(): void {
    // Before the focus is read: a redraw rebuilds the rows the open menu acts on.
    this._contextMenu.close();
    this._clearMenuTarget();
    const focus = this._focusKey();
    // The body and the list are kept; the sections are replaced, so their positions
    // are read before the redraw and put back after it.
    const scroll = this._scrollTops();
    this._redrawPending = false;
    // A redraw rebuilds the list: a fold or a spring has nothing left to act on.
    this._stopHarmonica();
    this._sections = [];
    this._baseHeights = [];
    this.node.classList.remove('jp-mod-harmonica');
    // First: a countdown that ran out marks the state locked, and the body follows.
    this._renderLock();
    const s = this._status;
    const unlocked = !!s?.unlocked;
    // Every header icon keeps its place on every view; one that cannot act here
    // is disabled, so a click aimed at it does nothing and Lock never moves.
    const onList = this._view === 'main';
    this._lockButton.disabled = !unlocked;
    if (!unlocked && this._armed === LOCK) {
      // Locked by another route: nothing is left to confirm.
      this._disarm();
    }
    this._addButton.disabled = !unlocked || !onList;
    this._filterButton.disabled = !unlocked || !onList;
    // The pressed state is drawn with a class, which says nothing to a screen reader.
    this._filterButton.classList.toggle('jp-mod-active', this._filterShown);
    this._filterButton.setAttribute('aria-pressed', String(this._filterShown));
    this._cogButton.classList.toggle(
      'jp-mod-active',
      this._view === 'settings'
    );
    this._cogButton.setAttribute(
      'aria-pressed',
      String(this._view === 'settings')
    );
    this._renderBanner();

    this._body.replaceChildren();
    if (s) {
      if (this._view === 'settings') {
        this._renderSettings(s);
      } else if (!s.initialized) {
        this._renderCreate(s);
      } else if (!s.unlocked) {
        this._renderLocked(s);
      } else {
        if (this._filterShown) {
          const box = el('div', `${C}-filterBox`);
          box.appendChild(this._filter);
          this._body.appendChild(box);
        }
        this._body.appendChild(this._list);
        this._renderList();
      }
    }
    this._restoreFocus(focus);
    this._restoreScrollTops(scroll);
    this._syncGutter();
  }

  /** The scroll positions on screen now, to put back after a redraw. */
  private _scrollTops(): IScrollTops {
    return {
      body: this._body.scrollTop,
      list: this._list.scrollTop,
      sections: new Map(
        this._sections.map(s => [s.category, s.viewport.scrollTop])
      )
    };
  }

  /**
   * Put back the positions read before a redraw, clamped to the new content's length.
   * A section that is gone, or a first render, keeps its top.
   */
  private _restoreScrollTops(tops: IScrollTops): void {
    const restore = (node: HTMLElement, top: number): void => {
      const max = node.scrollHeight - node.clientHeight;
      // jsdom answers 0 for both; the browser clamps the assignment itself.
      node.scrollTop = max > 0 ? Math.min(top, max) : top;
    };
    restore(this._body, tops.body);
    restore(this._list, tops.list);
    for (const section of this._sections) {
      const top = tops.sections.get(section.category);
      if (top !== undefined) {
        restore(section.viewport, top);
      }
    }
  }

  /**
   * The scrollbar width the status row outside takes as extra right padding. It comes
   * from the probe that always shows a scrollbar, so the row keeps one place in every
   * view and section.
   */
  private _syncGutter(): void {
    // Measured: an overlay scrollbar takes no width, so a fixed value would be wrong.
    const gutter =
      this._gutterProbe.offsetWidth - this._gutterProbe.clientWidth;
    this.node.style.setProperty('--jp-passkey-vault-gutter', `${gutter}px`);
  }

  /** Draw the Lock icon and the status row, armed or at rest. */
  private _renderLock(): void {
    const armed = this._armed === LOCK;
    const title = armed ? LOCK_AGAIN : LOCK;
    this._lockButton.classList.toggle('jp-mod-confirm', armed);
    this._lockButton.title = title;
    this._lockButton.setAttribute('aria-label', title);
    this._renderStatus();
  }

  private _renderBanner(): void {
    const shown = JSON.stringify([
      this._view === 'main' ? this._status?.holder.notice : null,
      this._message?.text,
      this._readError
    ]);
    if (shown === this._bannerShown) {
      // role=status announces every change: an unchanged banner is left alone.
      return;
    }
    this._bannerShown = shown;
    const lost = this._readError === NO_CONNECTION;
    this._strip.textContent = lost ? `${NO_CONNECTION} - retrying.` : '';
    this._strip.hidden = !lost;
    this._banner.replaceChildren();
    // The fallback notice as the server wrote it: what happened and why, in one line.
    if (this._status?.holder.notice && this._view === 'main') {
      this._banner.appendChild(
        el('div', `${C}-notice`, this._status.holder.notice)
      );
    }
    if (this._message) {
      const line = el('div', `${C}-message`, this._message.text);
      line.dataset.kind = 'info';
      this._banner.appendChild(line);
    }
    if (this._readError && !lost) {
      const line = el('div', `${C}-message`, this._readError);
      line.dataset.kind = 'error';
      this._banner.appendChild(line);
    }
    if (this._sections.length > 0) {
      // The strip sits above the body that holds the list and the banner below it, so a
      // line appearing or expiring changes the list's height. Mid-fold only that height
      // is read: the fold's next frame scales both heights onto it when the list shrinks
      // and its last frame lays out the rest, so the entering band never blanks its
      // viewport or flips its aria-expanded for one frame.
      if (this._folding) {
        this._listHeight = this._list.getBoundingClientRect().height;
      } else {
        this._layoutHeights();
      }
    }
  }

  /** The key of the control that has focus in this panel, to find it again after a render. */
  private _focusKey(): string | undefined {
    const active = document.activeElement as HTMLElement | null;
    return active && this.node.contains(active)
      ? active.dataset.focusKey
      : undefined;
  }

  private _restoreFocus(key: string | undefined): void {
    if (key === undefined) {
      return;
    }
    const nodes = Array.from(
      this.node.querySelectorAll<HTMLElement>('[data-focus-key]')
    );
    // The focused control can be gone (a deleted entry, a lock): keep focus in the
    // panel rather than dropping it to the page - on the filter, or on Refresh, never
    // on a control whose next Space or Enter would start an action.
    const target =
      nodes.find(
        node =>
          node.dataset.focusKey === key &&
          !(node as HTMLButtonElement).disabled &&
          // A folded section's rows stay rendered but are inert: the browser
          // refuses focus there, so the fallback below must take over.
          node.closest('[inert]') === null
      ) ?? (this._filter.isConnected ? this._filter : this._refreshButton);
    // A row can sit outside its viewport's scroll position: bringing it into view
    // would move a scrollbar a redraw must leave alone.
    target.focus({ preventScroll: true });
  }

  private _renderStatus(): void {
    const s = this._status;
    this._statusLine.replaceChildren();
    if (!s) {
      return;
    }
    const icon = s.initialized ? vaultIcon : lockIcon;
    if (this.title.icon !== icon) {
      this.title.icon = icon;
    }
    const remaining = this._remaining();
    const unlocked = s.unlocked && remaining !== null && remaining > 0;
    const diode = el('span', `${C}-diode`);
    diode.classList.toggle('jp-mod-active', unlocked);
    // Said here, under the icon: a line in the banner would stand at the far end of a
    // full list and move the category bands.
    const armed = unlocked && this._armed === LOCK;
    const text = !s.initialized
      ? 'No vault'
      : armed
        ? LOCK_AGAIN
        : unlocked
          ? `Unlocked, ${formatRemaining(remaining)} left`
          : 'Locked';
    this._statusLine.append(diode, el('span', `${C}-stateText`, text));
    if (!armed) {
      const holder = el('span', `${C}-holder`, s.holder.name);
      holder.title = s.holder.name;
      this._statusLine.append(holder);
    }
    // The key runs out between two reads: draw the state again then, so the locked
    // view comes at the expiry, not up to REFRESH_MS later. Only while the poll runs.
    this._stopExpiry();
    if (unlocked && this._timer !== null) {
      this._expiryTimer = window.setTimeout(() => {
        this._expiryTimer = null;
        // A hidden tab reads nothing (`_tick`); it reads when it is shown again.
        if (!document.hidden) {
          this._renderStatus();
        }
      }, remaining * 1000);
    }
    if (s.unlocked && !unlocked) {
      // The local countdown ran out before the next read: take it as locked, then
      // read. Marking it first means a failed read cannot bring this branch back
      // round and read again without end.
      this._status = { ...s, unlocked: false, remaining: null };
      // Not while an action runs: it reads when it ends (see `_tick`).
      if (!this._busy) {
        void this.refresh();
      }
    }
  }

  private _renderCreate(s: IStatus): void {
    const section = el('div', `${C}-empty`);
    if (isIpAddress(this._host)) {
      // Said before the passphrase is typed: here the vault gets no passkey.
      section.appendChild(el('p', `${C}-hint`, sentence(ipAddressAdvice())));
    }
    section.appendChild(
      this._button('Create vault', () => this._create(s), true)
    );
    this._body.appendChild(section);
  }

  private _renderLocked(s: IStatus): void {
    const section = el('div', `${C}-empty`);
    const usable = matchingSlots(s.slots, this._host).length > 0;
    const pair = pairSlot(s.slots);
    // Password and passkey added at another port or scheme of this host: a passkey
    // with no PRF added here would end in the refusal of a second one.
    const elsewhere = s.slots.find(
      x => x.type === 'password-passkey' && x.rp_id === this._host
    );
    if (usable) {
      section.appendChild(
        this._button('Unlock with passkey', () => this._unlockPasskey(), true)
      );
    } else if (!pair) {
      section.appendChild(
        el(
          'p',
          `${C}-hint`,
          isIpAddress(this._host)
            ? sentence(ipAddressAdvice(s.slots))
            : elsewhere
              ? `Password and passkey added at ${elsewhere.origin} - open JupyterLab there`
              : 'No passkey configured'
        )
      );
    }
    if (pair) {
      section.appendChild(
        this._button(
          'Unlock with password and passkey',
          () => this._unlockPair(pair),
          !usable
        )
      );
    }
    if (s.slots.some(x => x.type === 'password')) {
      section.appendChild(
        this._button(
          'Unlock with password',
          () => this._unlockPassword(),
          // The way in where this hostname has no passkey.
          !usable
        )
      );
    }
    // A link, not a button: the passkey is the way in, the passphrase the fallback.
    const recovery = this._button('Use recovery passphrase', () =>
      this._unlockRecovery()
    );
    recovery.className = `${C}-link`;
    section.appendChild(recovery);
    this._body.appendChild(section);
  }

  private _renderList(): void {
    const focus = this._focusKey();
    this._fillList();
    this._restoreFocus(focus);
    // Filtering can drop the list below the overflow threshold and remove the scrollbar.
    this._syncGutter();
  }

  private _fillList(): void {
    this._stopHarmonica();
    this._sections = [];
    this._baseHeights = [];
    const query = this._filter.value.trim().toLowerCase();
    const shown = this._entries.filter(
      e =>
        !query ||
        [e.name, e.username, e.url].some(v => v.toLowerCase().includes(query))
    );
    this._list.replaceChildren();
    if (shown.length === 0) {
      this._openCategory = null;
      this.node.classList.remove('jp-mod-harmonica');
      this._list.appendChild(
        el(
          'p',
          `${C}-hint`,
          !this._entriesRead
            ? 'The entries could not be read.'
            : this._entries.length
              ? 'No entry matches the filter.'
              : 'No entries yet.'
        )
      );
      this._syncGutter();
      return;
    }
    const spellings = this._spellings();
    const groups = new Map<string, IEntry[]>();
    for (const e of shown) {
      const key = (e.category || 'Uncategorised').toLowerCase();
      groups.set(key, [...(groups.get(key) ?? []), e]);
    }
    const categories = [...groups.keys()].sort((a, b) => a.localeCompare(b));
    // The open category stays open after a filter change while it has matches;
    // otherwise the first with matches opens.
    const focus = Math.max(0, categories.indexOf(this._openCategory ?? ''));
    this._focus = focus;
    this._openCategory = categories[focus];
    categories.forEach((category, i) => {
      const group = groups.get(category) as IEntry[];
      // A section, as in the cog view; the separator is drawn only while it is folded, so the open section draws none.
      const section = el('div', `${C}-section`);
      // A band: the same button with aria-expanded as the AI assistants panels' headers.
      const header = el('button', `${C}-sectionHeader`);
      header.type = 'button';
      header.dataset.focusKey = `category:${category}`;
      // Drawn now, as _apply draws it: the glyph sets the band's height, and the first _measure reads the band.
      const caret = el('span', `${C}-caret`, i === this._focus ? '▾' : '▸');
      // Decorative - the state it draws is already on the header's aria-expanded.
      caret.setAttribute('aria-hidden', 'true');
      header.append(
        caret,
        el(
          'span',
          `${C}-sectionLabel`,
          `${spellings.get(category) ?? 'Uncategorised'} (${group.length})`
        )
      );
      header.addEventListener('click', () => this._openSection(i));
      // The viewport owns the scrollbar at the panel's right edge; the rows scroll
      // inside it. Collapsed viewports keep their rows for the pull preview.
      const viewport = el('div', `${C}-viewport`);
      for (const e of group) {
        viewport.appendChild(this._row(e));
      }
      section.append(header, viewport);
      this._list.appendChild(section);
      this._sections.push({ category, section, header, caret, viewport });
    });
    this.node.classList.add('jp-mod-harmonica');
    this._layoutHeights();
  }

  /**
   * The spelling shown of each category in use, by its lower case. Of several, the first
   * in code order, as the server stores it (`_spelling` in service.py).
   */
  private _spellings(): Map<string, string> {
    const used = this._entries.map(e => e.category).sort();
    return new Map(used.reverse().map(c => [c.toLowerCase(), c]));
  }

  // -- harmonica ------------------------------------------------------------

  /** One category takes the list's height; the pull is a render offset on top of it. */
  private _layoutHeights(): void {
    this._measure();
    const free = this._freeSpace();
    this._baseHeights = this._sections.map((_, i) =>
      i === this._focus ? free : 0
    );
    this._syncGutter();
    this._apply();
  }

  /**
   * Read the list's height, each section's band and the height of its rows. Only a
   * layout, a resize and a wheel event before its first write call it: an animation
   * frame draws from these sizes and reads no layout.
   */
  private _measure(): void {
    this._bands = 0;
    // Fractional sizes: offsetHeight rounds each band, and the rounding leaves a gap or an overflow under the last band.
    for (const s of this._sections) {
      this._bands +=
        s.section.getBoundingClientRect().height -
        s.viewport.getBoundingClientRect().height;
    }
    this._listHeight = this._list.getBoundingClientRect().height;
    this._rowHeights = this._sections.map(s => s.viewport.scrollHeight);
  }

  /** The rows' space: the list less each section's band, clamped at 0. */
  private _freeSpace(): number {
    return Math.max(0, this._listHeight - this._bands);
  }

  /** Draw the base heights, with the pull as an offset on its two boundary sections. */
  private _apply(): void {
    const short = this._freeSpace() <= 0;
    this._list.classList.toggle('jp-mod-short', short);
    this._sections.forEach((s, i) => {
      // Boundary tests read the base height, never the rendered one.
      const base = this._baseHeights[i] ?? 0;
      const pull = Math.max(0, this._pull.amount);
      let extra = 0;
      if (pull > 0) {
        if (i === this._pull.from) {
          extra = -pull;
        } else if (i === this._pull.to) {
          extra = pull;
        }
      }
      // A panel too short for the bands: the open category keeps its natural height
      // and the list scrolls, so no band is hidden.
      s.viewport.style.height =
        short && i === this._focus ? '' : `${Math.max(0, base + extra)}px`;
      // A pull shows a folded neighbour without opening it: openness is the base height.
      const open = short ? i === this._focus : base > 0;
      s.header.setAttribute('aria-expanded', String(open));
      s.caret.textContent = open ? '▾' : '▸';
      // Collapsed rows stay rendered for the pull preview but leave the tab order.
      if (open) {
        s.viewport.removeAttribute('inert');
      } else {
        s.viewport.setAttribute('inert', '');
      }
    });
  }

  /** Open a category from its band: every other one folds to its band at once. */
  private _openSection(i: number): void {
    this._clearContinuation();
    this._coastDone = true;
    if (this._folding) {
      return;
    }
    this._stopHarmonica();
    this._focus = i;
    this._openCategory = this._sections[i].category;
    this._layoutHeights();
    this._sections[i].viewport.scrollTop = 0;
  }

  /** The focused category takes up to `step` px more, from the other open sections. */
  private _grow(step: number): boolean {
    let want = Math.min(
      step,
      this._freeSpace() - (this._baseHeights[this._focus] ?? 0)
    );
    if (want <= 0) {
      return false;
    }
    const others = this._baseHeights
      .map((h, i) => (i !== this._focus && h > 0 ? i : -1))
      .filter(i => i >= 0);
    const total = others.reduce((sum, i) => sum + this._baseHeights[i], 0);
    if (total <= 0) {
      return false;
    }
    want = Math.min(want, total);
    let left = want;
    others.forEach((i, n) => {
      const take = Math.min(
        n === others.length - 1
          ? left
          : Math.round((want * this._baseHeights[i]) / total),
        this._baseHeights[i],
        left
      );
      this._baseHeights[i] -= take;
      left -= take;
    });
    this._baseHeights[this._focus] += want - left;
    this._apply();
    return true;
  }

  /** The give length: 48px, else half the base rounded down, never under 3px. */
  private _giveLength(base: number): number {
    return base >= GIVE_BASE_PX ? GIVE_PX : Math.max(3, Math.floor(base / 2));
  }

  /** Cancel the idle timer and the frame of a running spring; a glide stops too. */
  private _stopSpring(): void {
    this._stopGlide();
    if (this._pullTimer !== null) {
      window.clearTimeout(this._pullTimer);
      this._pullTimer = null;
    }
    if (this._frame !== null) {
      window.cancelAnimationFrame(this._frame);
      this._frame = null;
    }
  }

  /** Stop the glide: its animation frame and its coast stop. */
  private _stopGlide(): void {
    if (this._coastStopTimer === null) {
      return;
    }
    window.clearTimeout(this._coastStopTimer);
    this._coastStopTimer = null;
    if (this._frame !== null) {
      window.cancelAnimationFrame(this._frame);
      this._frame = null;
    }
  }

  /**
   * Arm the glide's coast stop; the first let-go event starts the glide and each
   * later one of the same swipe restarts the stop.
   */
  private _armCoastStop(): void {
    if (this._coastStopTimer !== null) {
      window.clearTimeout(this._coastStopTimer);
    }
    this._coastStopTimer = window.setTimeout(() => {
      this._stopGlide();
      this._flushRedraw();
    }, COAST_STOP_MS);
  }

  private _clearPull(): void {
    this._stopSpring();
    if (this._pull.from !== -1) {
      this._pull = { from: -1, to: -1, amount: 0 };
      this._apply();
    }
  }

  /** Arm the 160ms idle spring that returns a short pull to rest. */
  private _armSpring(): void {
    this._stopSpring();
    this._pullTimer = window.setTimeout(
      () => this._springBack(),
      PULL_RELEASE_MS
    );
  }

  /** The damped spring of the pull preview; it moves no scroll position. */
  private _springBack(): void {
    this._pullTimer = null;
    const from = this._pull.amount;
    if (this._folding) {
      return;
    }
    if (from <= 0) {
      // A late let-go re-armed the spring in its negative half, where no frame runs:
      // settle the pull here, or the swipe would defer every refresh forever.
      this._pull = { from: -1, to: -1, amount: 0 };
      this._flushRedraw();
      return;
    }
    const start = Date.now();
    const frame = (): void => {
      const elapsed = Date.now() - start;
      const t = elapsed / 1000;
      const value = from * Math.exp(-8 * t) * Math.cos(19 * t);
      if (Math.abs(value) < 1 || elapsed >= SPRING_MS) {
        this._pull = { from: -1, to: -1, amount: 0 };
        this._frame = null;
        this._apply();
        this._flushRedraw();
        return;
      }
      this._pull.amount = value;
      this._apply();
      this._frame = window.requestAnimationFrame(frame);
    };
    this._frame = window.requestAnimationFrame(frame);
  }

  /**
   * Ease the neighbour in by max(3px, |dy| / 4) from the pull on screen, up to the
   * give length; the event that reaches it folds.
   */
  private _pullNext(i: number, to: number, dir: number, dy: number): void {
    // As `_measure` read them; the fold it may start reads no layout. The lists'
    // heights pin them.
    const rows: [number, number] = [this._rowHeights[i], this._rowHeights[to]];
    let from = Math.max(0, this._pull.amount);
    if (this._pull.from !== i || this._pull.to !== to) {
      // A direction change drops the preview and starts at zero.
      this._clearPull();
      from = 0;
    } else {
      this._stopSpring();
    }
    const give = this._giveLength(this._baseHeights[i] ?? 0);
    this._pull = {
      from: i,
      to,
      amount: Math.min(give, from + Math.max(3, Math.abs(dy) / 4))
    };
    this._apply();
    if (dir < 0) {
      // Upward, the neighbour previews its last rows.
      this._sections[to].viewport.scrollTop = rows[1];
    }
    if (this._pull.amount >= give) {
      // The event that reaches the give length folds on the same event.
      this._foldInto(to, dir, rows);
      return;
    }
    this._armSpring();
  }

  /**
   * Fold `from` into its band while `to` opens over FOLD_MS, ease-out cubic,
   * from the heights on screen: leaving at its base less the pull, entering
   * at the pull, both reaching 0 and the free space. `rows` are the leaving and the
   * entering lists' scroll heights, read before the event's first write: a frame
   * writes and reads no layout.
   */
  private _foldInto(to: number, dir: number, rows: [number, number]): void {
    if (to < 0 || to >= this._sections.length) {
      return;
    }
    this._folding = true;
    this._moved = true;
    const token = this._foldToken;
    this._stopSpring();
    const from = this._focus;
    const base = this._baseHeights[from] ?? 0;
    const give = this._giveLength(base);
    // The pull is the fold's starting height, so clearing it is what keeps it from
    // being subtracted twice.
    this._pull = { from: -1, to: -1, amount: 0 };
    let start = Date.now();
    const frame = (): void => {
      const p = Math.min(1, (Date.now() - start) / FOLD_MS);
      const e = 1 - Math.pow(1 - p, 3);
      const free = this._freeSpace();
      const leaveHeight = (base - give) * (1 - e);
      const enterHeight = give + (free - give) * e;
      // A banner that shrinks the list mid-fold scales both heights onto it.
      const fit =
        leaveHeight + enterHeight > free
          ? free / (leaveHeight + enterHeight)
          : 1;
      this._baseHeights[from] = Math.round(leaveHeight * fit);
      // The entering list takes the rest, so the two fill the free space exactly, whole or fractional.
      this._baseHeights[to] = free - this._baseHeights[from];
      this._apply();
      // The last rows stay in view through the fold: the leaving viewport pins to
      // its bottom; the entering one to its top downward, its bottom upward.
      this._sections[from].viewport.scrollTop = rows[0];
      this._sections[to].viewport.scrollTop = dir > 0 ? 0 : rows[1];
      if (p < 1) {
        this._frame = window.requestAnimationFrame(frame);
        return;
      }
      this._focus = to;
      this._openCategory = this._sections[to].category;
      this._folding = false;
      // The same swipe continues: its next events pull the next section from zero.
      if (token === this._foldToken) {
        this._continuation = true;
      }
      this._frame = null;
      // The rest heights take the measured free space, with no new read.
      this._baseHeights = this._sections.map((_, i) =>
        i === to ? this._freeSpace() : 0
      );
      this._apply();
    };
    this._endFold = () => {
      this._stopSpring();
      start = -Infinity;
      frame();
      return dir > 0 ? 0 : Math.max(0, rows[1] - this._freeSpace());
    };
    this._frame = window.requestAnimationFrame(frame);
  }

  /**
   * The glide after a let-go: the open rows scroll on from `v0` px/ms, slowing as
   * v0 * exp(-t / 325ms), until under 1px is left or the list end; it never pulls.
   * It runs on the panel's one animation frame, so a new movement, a band click, a
   * hide, a detach, a resize and a redraw cancel it as they cancel a spring. A press
   * also stops it. A touch on the touchpad stops the coast-out itself: with no
   * let-go event for COAST_STOP_MS the glide stops too.
   */
  private _glide(
    viewport: HTMLDivElement,
    base: number,
    dir: number,
    v0: number,
    from: number,
    rows: number
  ): void {
    // The caller measured the start and the rows before its first write: a frame
    // writes the scroll position and reads no layout.
    const end = dir > 0 ? rows - base : 0;
    this._clearPull();
    const start = Date.now();
    this._armCoastStop();
    const frame = (): void => {
      const left =
        v0 * GLIDE_TAU_MS * Math.exp(-(Date.now() - start) / GLIDE_TAU_MS);
      const top = from + dir * (v0 * GLIDE_TAU_MS - left);
      const atEnd = dir > 0 ? top >= end : top <= end;
      viewport.scrollTop = atEnd ? end : top;
      if (atEnd || left < 1) {
        this._frame = null;
        this._stopGlide();
        this._flushRedraw();
        return;
      }
      this._frame = window.requestAnimationFrame(frame);
    };
    this._frame = window.requestAnimationFrame(frame);
  }

  /** The next category with rows in a direction, or -1. */
  private _openFrom(i: number, dir: number): number {
    for (let j = i; j >= 0 && j < this._sections.length; j += dir) {
      if ((this._baseHeights[j] ?? 0) > 0) {
        return j;
      }
    }
    return -1;
  }

  /** Stop a fold, a spring, a glide and the coast-out, and drop the pull; the next render rebuilds the list. */
  private _stopHarmonica(): void {
    this._stopSpring();
    this._folding = false;
    this._coastDone = true;
    this._pull = { from: -1, to: -1, amount: 0 };
  }

  /** A swipe owns the viewports while a fold, a spring, a glide or a pull runs. */
  private _gestureRunning(): boolean {
    return (
      this._folding ||
      this._frame !== null ||
      this._pullTimer !== null ||
      this._coastStopTimer !== null ||
      this._pull.from !== -1
    );
  }

  /** Draw a redraw a running gesture held back, once the gesture has stopped. */
  private _flushRedraw(): void {
    if (this._redrawPending && !this._gestureRunning()) {
      this._render();
    }
  }

  /** A new gesture: the wheel no longer continues the fold. */
  private _clearContinuation(): void {
    this._continuation = false;
    this._foldToken += 1;
  }

  /**
   * The harmonica's one gesture: the wheel anywhere over the panel drives the category
   * in focus - expand, scroll, pull, then fold. The event that brings the pull to the
   * give length folds; nothing else does. The swipe reader tells what each event is. A
   * new movement always acts, also during a fold, which it ends at once. After a fold
   * the hand of the same movement stretches the next section's pull from zero. Between
   * the lift and a new movement, no event pulls or folds.
   */
  private readonly _onWheel = (e: WheelEvent): void => {
    // The reader needs every event, in order, also when the panel does nothing with it.
    const reading = this._reader.read(e);
    if (reading === 'new-swipe') {
      // A new movement stops the glide of the one before it.
      this._stopGlide();
      this._clearContinuation();
      this._lifted = false;
      this._moved = false;
      this._coastDone = false;
    } else if (reading === 'lift') {
      this._lifted = true;
    }
    // Only the swipe's first let-go event can start its glide.
    const glides = reading === 'let-go' && !this._coastDone;
    this._coastDone ||= glides;
    // Every later let-go event of that swipe restarts the glide's coast stop, also
    // when it moves nothing itself.
    if (reading === 'let-go' && this._coastStopTimer !== null) {
      this._armCoastStop();
    }
    if (
      this._view !== 'main' ||
      !this._status?.unlocked ||
      this._sections.length === 0
    ) {
      return;
    }
    if (!e.deltaY) {
      return;
    }
    const dy = this._reader.dy;
    const dir = dy > 0 ? 1 : -1;
    const falling = reading === 'brake' || reading === 'let-go';
    if (falling && this._pull.from !== -1) {
      // A brake or a let-go is no idle time: a pull on screen springs back 160ms after it.
      this._armSpring();
    }
    if (this._folding && reading !== 'new-swipe') {
      // A fold cancels every event of the movement that started it.
      e.preventDefault();
      return;
    }
    // The handler reads layout here and below, before its first write, never after.
    this._measure();
    // A new movement ends the fold. Reading where its list rests would force a layout.
    const rest = this._folding ? this._endFold() : null;
    // Until a lift is seen, the coast-out can read as the hand: only a movement that has
    // scrolled no rows and turned no section pulls, and mouse notches.
    const pulls = this._reader.liftSignal || !this._moved || this._reader.notch;
    if (this._continuation) {
      // Right after a fold the hand stretches the next section's pull from zero and
      // never scrolls the new section's rows, and a brake and the coast-out move
      // nothing. With no next section, the finger's events scroll the rows, below.
      const to = this._focus + dir;
      const next = to >= 0 && to < this._sections.length;
      if (next || this._lifted || reading === 'let-go') {
        e.preventDefault();
        if (!falling && pulls) {
          this._pullNext(this._focus, to, dir, dy);
        }
        return;
      }
    }
    if (this._freeSpace() <= 0) {
      // The bands alone do not fit: the list scrolls natively, as before.
      return;
    }
    e.preventDefault();
    let i = this._focus;
    let staleTop: number | null = null;
    if ((this._baseHeights[i] ?? 0) === 0) {
      i = this._openFrom(i, dir);
      if (i < 0 && this._baseHeights.every(h => h === 0)) {
        // The list had no room at its last layout and has some now, with no resize
        // message and no redraw: lay it out once, then act on this event. The focused
        // row position is read before the layout writes.
        staleTop = this._sections[this._focus].viewport.scrollTop;
        this._baseHeights = this._sections.map((_, j) =>
          j === this._focus ? this._freeSpace() : 0
        );
        this._apply();
        i = this._openFrom(this._focus, dir);
      }
      if (i < 0) {
        return;
      }
      this._focus = i;
    }
    const viewport = this._sections[i].viewport;
    const base = this._baseHeights[i] ?? 0;
    const top = rest ?? staleTop ?? viewport.scrollTop;
    // A list that cannot scroll is at its end in both directions.
    const atEnd = dir > 0 ? top + base >= this._rowHeights[i] - 1 : top <= 0;
    if (reading === 'let-go') {
      // The coast-out moves nothing itself: the glide scrolls the rows, and never pulls.
      if (glides && !atEnd) {
        this._glide(
          viewport,
          base,
          dir,
          this._reader.speed,
          top,
          this._rowHeights[i]
        );
      }
      return;
    }
    if (reading === 'brake') {
      // A brake scrolls the rows, also in its coast-out, but never pulls. Without the
      // signal, any brake can be the coast-out.
      const coasts = this._lifted || !this._reader.liftSignal;
      if (atEnd || (coasts && this._coastDone)) {
        return;
      }
    }
    const step = Math.min(Math.abs(dy) || 100, EXPAND_STEP);
    // 1. The focused category takes the whole list first.
    if (this._grow(step)) {
      this._clearPull();
      return;
    }
    // 2. Then its rows scroll.
    if (!atEnd) {
      this._clearPull();
      viewport.scrollTop = top + dy;
      this._moved = true;
      return;
    }
    // 3. At the list end the neighbour eases in, up to the give length.
    const to = i + dir;
    if (to < 0 || to >= this._sections.length) {
      this._clearPull();
      return;
    }
    if (pulls) {
      this._pullNext(i, to, dir, dy);
    }
  };

  /**
   * A row is the entry's name, username and last-used age; a click or Enter opens its
   * popup. A web secret's row has an `expired` badge after the name when it stores
   * cookies and none is left unexpired.
   */
  private _row(e: IEntry): HTMLElement {
    const line = el('button', `${C}-rowLine`);
    line.type = 'button';
    line.dataset.focusKey = `row:${e.name}`;
    line.setAttribute('aria-haspopup', 'dialog');
    line.append(
      el('span', `${C}-rowName`, e.name),
      el('span', `${C}-rowUser`, e.username),
      el('span', `${C}-rowAge`)
    );
    line.addEventListener('click', event => {
      // Enter and Space click with detail 0, a pointer with 1 or more.
      this.node.classList.toggle('jp-mod-mouseOpened', event.detail > 0);
      void this._open(e);
    });
    line.addEventListener('contextmenu', event => {
      // The row menu stands in for the browser's popup, which would cover it.
      event.preventDefault();
      if (this._busy) {
        return;
      }
      this._openRowMenu(e.name, event.clientX, event.clientY);
    });
    line.addEventListener('keydown', event => {
      // The two keyboard routes to the row menu, anchored at the row's bottom edge.
      if (
        event.key === 'ContextMenu' ||
        (event.shiftKey && event.key === 'F10')
      ) {
        event.preventDefault();
        if (this._busy) {
          return;
        }
        const rect = line.getBoundingClientRect();
        this._openRowMenu(e.name, rect.left, rect.bottom);
      }
    });
    this._paintAge(e, line);
    return line;
  }

  /**
   * Draw an entry's age on its row: the age text, the recent and stale classes, the
   * aria-label's part and the tooltip, and a web secret's `expired` badge. The tick
   * runs it again while the row stands, so an age that crosses a threshold and a last
   * cookie that expires change without a redraw.
   */
  private _paintAge(e: IEntry, line: HTMLElement): void {
    const badge = line.querySelector('.jp-PasskeyVault-expired');
    if (this._allExpired(e) !== (badge !== null)) {
      if (badge) {
        badge.remove();
      } else {
        line.querySelector(`.${C}-rowName`)?.after(expiredBadge());
      }
    }
    const ago = formatAgo(e.used);
    const age = e.used ? Date.now() - Date.parse(e.used) : NaN;
    // The AI sessions panel's thresholds; never used counts as older than any age, so it dims.
    line.classList.toggle('jp-mod-recentlyActive', age < 60_000);
    line.classList.toggle(
      'jp-mod-stale',
      Number.isNaN(age) || age > 7 * 86_400_000
    );
    const label = [
      e.name,
      e.type === 'cookies' && entryTypeLabel(e.type),
      this._allExpired(e) && 'expired',
      e.username
    ]
      .filter(Boolean)
      .join(', ');
    const ageText = e.used ? `last used ${ago}` : 'never used';
    line.setAttribute('aria-label', `${label}, ${ageText}`);
    line.title = entryTooltip(e);
    const span = line.querySelector<HTMLElement>(`.${C}-rowAge`);
    if (span) {
      span.textContent = ago;
    }
  }

  /** True for a cookie entry that stores cookies and has none left unexpired. */
  private _allExpired(e: IEntry): boolean {
    return (
      e.type === 'cookies' &&
      !!e.cookies?.length &&
      e.cookies.every(c => cookieExpired(c))
    );
  }

  // -- row context menu -----------------------------------------------------

  /** Open the row menu at `x`, `y`; a running action owns the panel. */
  private _openRowMenu(name: string, x: number, y: number): void {
    if (this._busy) {
      return;
    }
    // The menu takes the pointer and the focus, so the row keeps its hover fill
    // through the mark until the menu closes; only one row carries it.
    this._clearMenuTarget();
    const row = Array.from(
      this.node.querySelectorAll<HTMLElement>('[data-focus-key]')
    ).find(node => node.dataset.focusKey === `row:${name}`);
    if (row) {
      row.classList.add('jp-mod-menuTarget');
      this._menuRow = row;
    }
    this._menuEntryName = name;
    this._contextMenu.open(x, y);
  }

  /** Remove the mark from the row whose menu was open. */
  private _clearMenuTarget(): void {
    this._menuRow?.classList.remove('jp-mod-menuTarget');
    this._menuRow = null;
  }

  /**
   * The entry a row-menu command acts on: the row that opened the menu, looked up
   * by name in the list last read - a redraw or a rename meanwhile leaves nothing
   * to act on - and only while the vault is unlocked.
   */
  private _menuTarget(): IEntry | undefined {
    return this._status?.unlocked
      ? this._entries.find(e => e.name === this._menuEntryName)
      : undefined;
  }

  /**
   * The rows' context menu, on the panel's own command registry: Open and Edit are
   * the popup's actions, Copy JSON exports the entry and Delete, alone in its group
   * under a separator, asks the popup's confirmation. A menu item whose entry is
   * gone acts on nothing.
   */
  private _rowMenu(): MenuSvg {
    const commands = new CommandRegistry();
    const add = (
      id: string,
      label: string,
      icon: LabIcon,
      run: (entry: IEntry) => void,
      className?: string
    ): void => {
      commands.addCommand(id, {
        label,
        icon,
        className,
        describedBy: { args: {} },
        execute: () => {
          const entry = this._menuTarget();
          if (entry) {
            run(entry);
          }
        }
      });
    };
    add('passkey-vault:row-open', 'Open', folderIcon, entry => {
      void this._open(entry);
    });
    add('passkey-vault:row-edit', 'Edit', editIcon, entry => {
      void this._edit(entry);
    });
    add('passkey-vault:row-copy', 'Copy JSON', copyIcon, entry => {
      void this._copy(entry);
    });
    add(
      'passkey-vault:row-delete',
      'Delete',
      deleteIcon,
      entry => {
        void this._delete(entry);
      },
      'jp-PasskeyVaultContextMenu-danger'
    );
    const menu = new MenuSvg({ commands });
    menu.addClass('jp-PasskeyVaultContextMenu');
    menu.addItem({ command: 'passkey-vault:row-open' });
    menu.addItem({ command: 'passkey-vault:row-edit' });
    menu.addItem({ command: 'passkey-vault:row-copy' });
    menu.addItem({ type: 'separator' });
    menu.addItem({ command: 'passkey-vault:row-delete' });
    return menu;
  }

  /** The cookie form's preview: the server reads the paste and writes nothing. */
  private readonly _parse = (text: string, url: string) =>
    this._api.parseCookies(text, url);

  private _renderSettings(s: IStatus): void {
    const security = this._section('Security');
    const h = s.holder;
    // Short values here; the explanations are the tooltips, and `vault status`
    // prints them all.
    // The holder's family (memory), with the mechanism (memory/memfd_secret) in
    // the tooltip.
    const about = `${h.name} - ${h.about}`;
    security.append(
      this._pair(
        'Key holder',
        h.name.split('/')[0],
        h.notice ? `${about}. ${h.notice}` : about
      ),
      this._pair('Protection', h.summary, h.protection)
    );
    // Every capability reads yes when the key is safer: yes is green, no amber.
    for (const d of h.details.filter(x => !CLI_ONLY.includes(x.key))) {
      const on = h.capabilities[d.key];
      const row = this._pair(d.label, on ? 'yes' : 'no', d.text);
      row.classList.add('jp-PasskeyVaultPanel-capability');
      row.dataset.capability = d.key;
      row.dataset.protection = on ? 'present' : 'missing';
      security.appendChild(row);
    }

    const methods = this._section('Unlock methods');
    if (!s.initialized) {
      methods.appendChild(el('p', `${C}-hint`, 'Create the vault first.'));
    } else {
      // Removing needs an unlocked vault; adding and changing need a proof, not an
      // unlock, so their buttons are offered locked as well.
      const remove = (
        key: string,
        request: () => Promise<void>,
        done: string
      ): HTMLButtonElement | undefined =>
        s.unlocked
          ? this._twoStep(key, 'Remove', () => this._act(request, done))
          : undefined;
      for (const slot of s.slots.filter(x => x.type === 'passkey')) {
        const detail = ['Added', ...dayAndMinute(slot.created)];
        methods.appendChild(
          this._method(
            'passkey',
            'Passkey',
            slot.rp_id === this._host
              ? detail
              : [...detail, `on ${slot.rp_id}`],
            remove(
              `passkey:${slot.cred_id}`,
              () => this._api.removePasskey(slot.cred_id as string),
              'Passkey removed'
            )
          )
        );
      }
      const mfa = mfaAdded(s);
      if (mfa) {
        const [day, minute] = dayAndMinute(mfa);
        // A vault written by 1.1.28 to 1.1.31 can hold one without the other.
        const whole =
          s.authenticator && s.slots.some(x => x.type === 'password');
        const half = s.authenticator
          ? 'App only, added'
          : 'Password only, added';
        methods.appendChild(
          this._method(
            'mfa',
            'Password and authenticator app',
            whole ? [`Added ${day}`, minute] : [half, day, minute],
            remove(
              'mfa',
              () => this._api.removeMfa(),
              'Password and authenticator app removed'
            )
          )
        );
      }
      for (const slot of s.slots.filter(x => x.type === 'password-passkey')) {
        const detail = [
          'Added',
          ...dayAndMinute(slot.created),
          '' // The label can name the authenticator, so the panel shows none.
        ];
        methods.appendChild(
          this._method(
            'pair',
            'Password and passkey',
            slot.origin === location.origin
              ? detail
              : [...detail, `on ${slot.origin}`],
            remove(
              'pair',
              () => this._api.removePasskey(slot.cred_id as string),
              'Password and passkey removed'
            )
          )
        );
      }
      // Always there: the vault is created with it, and it is changed, never removed.
      const change = this._button(
        'Change',
        () => this._changeRecovery(s),
        false,
        'recovery'
      );
      change.setAttribute('aria-label', trans.__('Change recovery passphrase'));
      methods.appendChild(
        this._method('recovery', 'Recovery passphrase', [], change)
      );
      if (
        !s.unlocked &&
        (s.authenticator || s.slots.some(x => x.type !== 'recovery'))
      ) {
        methods.appendChild(
          el('p', `${C}-hint`, 'Unlock the vault to remove an unlock method.')
        );
      }
      methods.appendChild(
        this._button('Add unlock method', () => this._addMethod(s))
      );
    }

    const sections = [security, methods];
    if (s.rotation) {
      const key = this._section('Data key');
      key.append(
        this._pair(
          'Created',
          s.rotation.created
            ? addedAt(s.rotation.created)
            : 'at the next unlock'
        ),
        this._pair(
          'Age',
          s.rotation.age_days === null
            ? 'none yet'
            : `${s.rotation.age_days} ${s.rotation.age_days === 1 ? 'day' : 'days'}`
        ),
        this._pair(
          'Period',
          s.rotation.period_days === 0
            ? 'off'
            : `${s.rotation.period_days} ${s.rotation.period_days === 1 ? 'day' : 'days'}`
        ),
        this._pair('Rotation due', s.rotation.due ? 'yes' : 'no')
      );
      // The server rotates only an unlocked vault.
      if (s.unlocked) {
        key.appendChild(this._button('Rotate data key', () => this._rotate(s)));
      } else if (s.rotation.due) {
        key.appendChild(
          el('p', `${C}-hint`, 'Unlock the vault to rotate the data key.')
        );
      }
      sections.push(key);
    }

    // The values in effect, read-only: the settings hold the panel's unlock duration;
    // the server's configuration file holds the rest.
    const settings = this._section('Settings');
    const period = s.rotation?.period_days ?? s.settings.rotate_days;
    const chosen = this._api.unlockSeconds;
    settings.append(
      this._pair(
        'Unlock duration',
        chosen === null || chosen === undefined
          ? formatMinutes(s.settings.unlock_minutes)
          : formatSeconds(chosen)
      ),
      this._pair('Reveal window', `${s.settings.reveal_seconds}s`),
      this._pair(
        'Shortest unlock password',
        `${s.settings.password_min_length} characters`
      ),
      this._pair('Key encryption', encryptionOf(s.slots)),
      this._pair(
        'Key rotation',
        period === 0 ? 'off' : `${period} ${period === 1 ? 'day' : 'days'}`
      ),
      this._pathPair('Vault file', s.path),
      this._button('Open settings', () => this._openSettings())
    );

    this._body.append(...sections, settings);
  }

  // -- small builders ---------------------------------------------------------

  private _section(title: string): HTMLElement {
    const section = el('div', `${C}-section`);
    section.appendChild(el('div', `${C}-sectionHeader`, title));
    return section;
  }

  /**
   * An unlock method's row: its name over a line of detail, and its one action.
   * Each part of the detail stays whole when the line wraps, so a date never breaks
   * at its hyphen. `kind` is for a stylesheet or a test to find the row by.
   */
  private _method(
    kind: 'recovery' | UnlockMethod,
    name: string,
    detail: string[],
    action?: HTMLButtonElement
  ): HTMLElement {
    const row = el('div', `${C}-method`);
    row.dataset.method = kind;
    const text = el('div', `${C}-methodText`);
    text.appendChild(el('div', `${C}-rowName`, name));
    if (detail.length > 0) {
      const line = el('div', `${C}-rowUser`);
      detail.forEach((part, i) =>
        line.append(i ? ' ' : '', el('span', '', part))
      );
      text.appendChild(line);
    }
    row.appendChild(text);
    if (action) {
      row.appendChild(action);
    }
    return row;
  }

  /** A label over a path on its own line. */
  private _pathPair(label: string, path: string): HTMLElement {
    const row = el('div', `${C}-pathPair`);
    row.append(el('div', `${C}-pairLabel`, label), pathValue(path));
    return row;
  }

  /** A label and a short value; `details`, when given, is the row's tooltip. */
  private _pair(label: string, value: string, details?: string): HTMLElement {
    const row = el('div', `${C}-pair`);
    if (details) {
      row.title = details;
    }
    row.append(
      el('span', `${C}-pairLabel`, label),
      el('span', `${C}-pairValue`, value)
    );
    return row;
  }

  private _button(
    label: string,
    onClick: () => void | Promise<void>,
    primary = false,
    focusKey = label
  ): HTMLButtonElement {
    const button = el(
      'button',
      `jp-mod-styled ${C}-button${primary ? ' jp-mod-accept' : ''}`,
      label
    );
    button.type = 'button';
    button.dataset.focusKey = focusKey;
    button.addEventListener('click', () => void onClick());
    return button;
  }

  private _iconButton(
    icon: LabIcon,
    title: string,
    onClick: () => void | Promise<void>
  ): HTMLButtonElement {
    const button = el('button', `${C}-iconButton`);
    button.type = 'button';
    button.title = title;
    button.setAttribute('aria-label', title);
    button.dataset.focusKey = title;
    button.appendChild(icon.element({ tag: 'span' }));
    button.addEventListener('click', () => void onClick());
    return button;
  }

  private readonly _api: VaultApi;
  private readonly _openSettings: () => void;
  private readonly _execute?: (command: string) => unknown;
  private readonly _host: string;
  private readonly _onRead?: (status: IStatus, since: number) => void;
  private readonly _lockButton: HTMLButtonElement;
  private readonly _addButton: HTMLButtonElement;
  private readonly _authButton: HTMLButtonElement;
  private readonly _filterButton: HTMLButtonElement;
  private readonly _cogButton: HTMLButtonElement;
  private readonly _refreshButton: HTMLButtonElement;
  private readonly _strip: HTMLDivElement;
  private readonly _statusLine: HTMLDivElement;
  private readonly _banner: HTMLDivElement;
  private readonly _body: HTMLDivElement;
  private readonly _gutterProbe: HTMLDivElement;
  private readonly _filter: HTMLInputElement;
  private readonly _list: HTMLDivElement;
  private readonly _contextMenu: MenuSvg;
  private _status: IStatus | null = null;
  private _readAt = 0;
  private _entries: IEntry[] = [];
  /** The entry name the open row menu acts on, as last read. */
  private _menuEntryName: string | null = null;
  /** The row marked while its menu is open, so its hover fill stays painted. */
  private _menuRow: HTMLElement | null = null;
  private _view: 'main' | 'settings' = 'main';
  private _filterShown = false;
  /** The category open at rest; a filter change keeps it while it has matches. */
  private _openCategory: string | null = null;
  private _sections: ICategory[] = [];
  private _baseHeights: number[] = [];
  /** The list's height, the bands' and each section's rows', as `_measure` last read them. */
  private _listHeight = 0;
  private _bands = 0;
  private _rowHeights: number[] = [];
  private _focus = 0;
  /** The pull preview: an offset on the two boundary sections, never a base height. */
  private _pull = { from: -1, to: -1, amount: 0 };
  private _pullTimer: number | null = null;
  private _folding = false;
  /** Draws the running fold's last frame now, and returns where its list rests. */
  private _endFold: () => number = () => 0;
  /** One reader for the panel's whole life: it keeps the lift signal. */
  private _reader = new SwipeReader();
  /** After a fold, the same swipe stretches the next section's pull. */
  private _continuation = false;
  /** This swipe's lift has been read. */
  private _lifted = false;
  /** This swipe has scrolled rows or turned a section. */
  private _moved = false;
  /**
   * This swipe's coast-out starts no glide and scrolls no rows: its first let-go event
   * has come, or a press, a band click, a hide, a detach, a resize or a redraw.
   */
  private _coastDone = false;
  private _foldToken = 0;
  private _frame: number | null = null;
  /** The glide's coast stop: no let-go event for COAST_STOP_MS stops the glide. */
  private _coastStopTimer: number | null = null;
  private _armed: string | null = null;
  private _bannerShown = '';
  private _entriesRead = true;
  private _armedAt = 0;
  private _armTimer: number | null = null;
  private _busy = false;
  /** The action that runs now, so a Lock pressed meanwhile can wait for it. */
  private _running: Promise<void> | null = null;
  /** A lock action runs now; a second Lock press is dropped as any second press is. */
  private _locking = false;
  /** A read ran during a gesture; its redraw waits for the gesture to stop. */
  private _redrawPending = false;
  private _message: Message_ = null;
  /** The id of the notification of the last failed action, until it is dismissed. */
  private _failure: string | null = null;
  /** Why the last read failed; the next successful read clears it. */
  private _readError: string | null = null;
  /** The number of the last read sent, and of the newest one the server answered. */
  private _reads = 0;
  private _answered = 0;
  private _timer: number | null = null;
  /** Fires when the local countdown of the unlock runs out. */
  private _expiryTimer: number | null = null;
}
