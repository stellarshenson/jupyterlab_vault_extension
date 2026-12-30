/**
 * Unit tests for the vault frontend: passkey slot matching and the two ceremonies,
 * the panel's views, the entry form and the settings wiring. The REST
 * API, the dialogs and WebAuthn are faked; the panel renders into jsdom.
 */

import { MessageLoop } from '@lumino/messaging';
import { Widget } from '@lumino/widgets';

const mockAskSecret = jest.fn();
const mockEditEntry = jest.fn();
const mockViewEntry = jest.fn();
const mockConfirmDelete = jest.fn();
const mockChoose = jest.fn();
/** Every context menu the panel built, in order: its commands, classes, items and opens. */
const mockMenus: any[] = [];
// Add asks the kind of entry first; a password unless a test says otherwise.
const mockChooseType = jest.fn(async (): Promise<string | null> => 'login');
const mockLaunch = jest.fn();
// Each notification gets its own id, as JupyterLab's do.
const mockWarning: jest.Mock = jest.fn(
  () => `warn-${mockWarning.mock.calls.length}`
);
const mockError: jest.Mock = jest.fn(
  () => `error-${mockError.mock.calls.length}`
);
const mockDismiss = jest.fn();
const mockEmit = jest.fn();
jest.mock('../passphrase', () => ({
  askSecret: (...a: any[]) => mockAskSecret(...a),
  launchWithEscape: (...a: any[]) => mockLaunch(...a)
}));
jest.mock('../vault/dialogs', () => {
  const actual = jest.requireActual('../vault/dialogs');
  return {
    ...actual,
    editEntry: (...a: any[]) => mockEditEntry(...a),
    viewEntry: (...a: any[]) => mockViewEntry(...a),
    confirmDelete: (...a: any[]) => mockConfirmDelete(...a),
    chooseUnlockMethod: (...a: any[]) => mockChoose(...a),
    chooseEntryType: () => mockChooseType()
  };
});
jest.mock('@jupyterlab/apputils', () => ({
  Dialog: class {
    static cancelButton(o: any = {}): any {
      return { accept: false, ...o };
    }
    static okButton(o: any = {}): any {
      return { accept: true, ...o };
    }
    static warnButton(o: any = {}): any {
      return { accept: true, ...o };
    }
    rejected = false;
    constructor(readonly options: any) {}
    addClass(): void {}
    reject(): void {
      this.rejected = true;
    }
  },
  Notification: {
    warning: (...a: any[]) => mockWarning(...a),
    error: (...a: any[]) => mockError(...a),
    dismiss: (...a: any[]) => mockDismiss(...a),
    emit: (...a: any[]) => mockEmit(...a)
  }
}));

/**
 * Answer the dialogs the code under test opens itself, by title: accept or not, the
 * label of the button pressed, or for the method chooser the methods pressed in turn,
 * then Escape. `code` is typed into a dialog that asks a code.
 */
function answerDialogs(
  accept: Record<string, boolean | string | string[]>,
  code = ''
): void {
  mockLaunch.mockImplementation(async (dialog: any) => {
    const answer = accept[dialog.options.title] ?? false;
    if (Array.isArray(answer)) {
      dialog.options.body.chosen = answer.shift() ?? null;
      return { button: { accept: false } };
    }
    if (dialog.options.body?.code) {
      dialog.options.body.code.value = code;
    }
    return {
      button:
        typeof answer === 'string'
          ? dialog.options.buttons.find((b: any) => b.label === answer)
          : { accept: answer }
    };
  });
}
// Only the icons are used; the real module drags in untransformed ESM React code.
jest.mock('@jupyterlab/ui-components', () => {
  // One object per stock icon, so a test can tell which icon a command carries.
  const icon = () => ({ element: () => document.createElement('span') });
  return {
    addIcon: icon(),
    copyIcon: icon(),
    deleteIcon: icon(),
    editIcon: icon(),
    filterIcon: icon(),
    folderIcon: icon(),
    lockIcon: icon(),
    refreshIcon: icon(),
    settingsIcon: icon(),
    MenuSvg: class {
      readonly commands: any;
      readonly classes: string[] = [];
      readonly items: any[] = [];
      readonly opened: { x: number; y: number }[] = [];
      /** The close handlers; the panel returns focus to the row when the menu closes. */
      readonly aboutToClose = {
        callbacks: [] as (() => void)[],
        connect(callback: () => void): void {
          this.callbacks.push(callback);
        },
        emit(): void {
          for (const callback of this.callbacks) {
            callback();
          }
        }
      };
      /** How many times the panel closed the menu. */
      closes = 0;
      /** Whether the menu is open; closing an open menu tells the panel. */
      isOpen = false;
      constructor(options: any) {
        this.commands = options.commands;
        mockMenus.push(this);
      }
      addClass(name: string): void {
        this.classes.push(name);
      }
      addItem(item: any): void {
        this.items.push(item);
      }
      open(x: number, y: number): void {
        this.opened.push({ x, y });
        this.isOpen = true;
      }
      close(): void {
        this.closes += 1;
        if (this.isOpen) {
          this.isOpen = false;
          this.aboutToClose.emit();
        }
      }
    },
    LabIcon: class {
      constructor(private readonly _options: { name: string }) {}
      element() {
        const span = document.createElement('span');
        span.dataset.icon = this._options.name;
        return span;
      }
    }
  };
});

import { ServerConnection } from '@jupyterlab/services';
import {
  copyIcon,
  deleteIcon,
  editIcon,
  folderIcon
} from '@jupyterlab/ui-components';
import {
  ISlot,
  IStatus,
  NoAnswer,
  Proof,
  VaultApi,
  VaultError
} from '../vault/api';
import {
  askProof,
  askRevealProof,
  EntryForm,
  EntryView,
  registerMfa,
  registerWithProof,
  sentence,
  unlockWithChoice,
  unlockWithPair
} from '../vault/dialogs';
import { setTranslator } from '../trans';
import {
  ARM_DELAY_MS,
  ARM_LAPSE_MS,
  entryTooltip,
  formatMinutes,
  formatRemaining,
  formatSeconds,
  raiseSuccessToast,
  REFRESH_MS,
  VaultPanel
} from '../vault/panel';
import { connectSettings } from '../vault/plugin';
import { SwipeReader } from '../vault/swipe';
import { newSetupKey, otpauthUri } from '../vault/totp';
import {
  describeFailure,
  ipAddressAdvice,
  matchingSlots,
  pairSlot,
  registerPasskey,
  unlockWithPasskey
} from '../vault/webauthn';
import recordings from './swipe-recordings.json';
import { b64urlToBuf } from '../passkey-util';

const HOST = 'lab.example.com';
/** A server challenge: 32 bytes, base64url. */
const CHALLENGE = 'Y2hhbGxlbmdlLWNoYWxsZW5nZS1jaGFsbGVuZ2UtMzI';

/** What a lost answer or a 5xx of the request that adds an unlock method says. */
const MAYBE_ADDED =
  'the server did not confirm the method - it may have been added; check the cog';

/**
 * What an action the vault did not confirm says: the reason, then where its outcome
 * shows. Create's points at whether the vault exists, with no advice to create again.
 */
const NOT_CONFIRMED = 'Not confirmed - no server answer; wait for the panel.';
const CREATE_NOT_CONFIRMED =
  'Vault creation not confirmed - the server stopped answering.';

/** The line of a declined Password and passkey: what happened, then the ways in. */
const NO_PRF =
  'no PRF - passkey not added; use another passkey or Password and authenticator app';

/** A refusal of a slot request too long to fit a notification with the unused passkey. */
const TOO_MANY_CODES =
  'too many wrong codes - codes are refused until the vault is unlocked with a passkey or the recovery passphrase';

/**
 * The error the real `VaultApi` makes of an answer that is not the vault's: the
 * Jupyter server's 403 after a hub logout, or its 404 with no vault routes.
 */
async function notTheVault(code: 403 | 404): Promise<VaultError> {
  const spy = jest.spyOn(ServerConnection, 'makeRequest').mockResolvedValue({
    ok: false,
    status: code,
    text: async () => ''
  } as any);
  try {
    return await new VaultApi({ baseUrl: 'http://host/' } as any)
      .lock()
      .catch(e => e);
  } finally {
    spy.mockRestore();
  }
}

/** `text` as a regular expression that matches only itself. */
const literally = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * A failure after the browser created a passkey that no slot holds: the reason, then
 * the passkey named by its creation time, to the second.
 */
const unused = (why: string) =>
  new RegExp(
    `^${literally(why)}; delete the unused passkey dated \\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2} UTC$`
  );

/** The answer of a passkey with no PRF to a `get`, and that answer as it is sent. */
const signed = () => ({
  rawId: new Uint8Array([9]).buffer,
  response: {
    clientDataJSON: new Uint8Array([1]).buffer,
    authenticatorData: new Uint8Array([2]).buffer,
    signature: new Uint8Array([3]).buffer
  },
  getClientExtensionResults: () => ({})
});
const ASSERTION = {
  cred_id: 'CQ',
  client_data: 'AQ',
  authenticator_data: 'Ag',
  signature: 'Aw'
};
/** The answer of `noPrfBrowser`'s `create` as it is sent. */
const REGISTRATION = { client_data: 'BA', attestation_object: 'BQ' };

/**
 * A browser whose passkey has no PRF: `create` gives its client data and attestation
 * object, `get` signs.
 */
function noPrfBrowser(): { create: jest.Mock; get: jest.Mock } {
  const create = jest.fn().mockResolvedValue({
    rawId: new Uint8Array([9]).buffer,
    response: {
      clientDataJSON: new Uint8Array([4]).buffer,
      attestationObject: new Uint8Array([5]).buffer
    }
  });
  const get = jest.fn().mockImplementation(async () => signed());
  Object.defineProperty(navigator, 'credentials', {
    value: { get, create },
    configurable: true
  });
  return { create, get };
}

function status(over: Partial<IStatus> = {}): IStatus {
  return {
    initialized: true,
    unlocked: true,
    remaining: 4 * 3600,
    holder: {
      name: 'gpg-agent',
      about: 'a GnuPG agent of its own',
      summary: 'reduced',
      protection: 'not kept out of swap',
      capabilities: {
        locked_memory: false,
        no_core_dump: true,
        holder_ttl: true,
        locks_on_restart: true,
        container_isolated: true
      },
      details: [
        {
          key: 'locked_memory',
          label: 'Never in swap',
          text: "the holder's copy of the key can be written to swap"
        },
        {
          key: 'no_core_dump',
          label: 'Never in crash dumps',
          text: "a crash dump never contains the holder's copy of the key"
        },
        {
          key: 'holder_ttl',
          label: 'Expires on its own',
          text: 'the key is deleted at expiry even if the server stops'
        },
        {
          key: 'locks_on_restart',
          label: 'Locks on server restart',
          text: 'a Jupyter server restart locks the vault, so it must be unlocked again'
        },
        {
          key: 'container_isolated',
          label: 'Isolated from containers',
          text: 'other containers cannot read the key'
        }
      ],
      notice: null
    },
    slots: [
      { type: 'recovery', kdf: 'argon2id' },
      {
        type: 'passkey',
        cred_id: 'AAEC',
        rp_id: HOST,
        prf_salt: 'c2FsdA',
        label: 'laptop',
        created: '2026-09-26T10:00:00Z'
      }
    ],
    settings: {
      unlock_minutes: 240,
      password_min_length: 12,
      reveal_seconds: 60,
      rotate_days: 365
    },
    rotation: {
      created: '2026-10-11T10:00:00Z',
      age_days: 10,
      period_days: 365,
      due: false
    },
    path: '~/.local/share/jupyterlab-passkey/vault.json',
    ...over
  };
}

const ENTRIES = [
  {
    name: 'github/api',
    username: 'me',
    url: 'https://github.com',
    category: 'infra',
    notes: '',
    created: '',
    updated: ''
  },
  {
    name: 'gitlab/api',
    username: 'kj',
    url: 'https://gitlab.example',
    category: 'infra',
    notes: '',
    created: '',
    updated: ''
  },
  {
    name: 'nas/ugos',
    username: 'konrad',
    url: 'https://nas',
    category: 'home',
    notes: '{"ip": "1"}',
    created: '',
    updated: ''
  }
];

/** The status with no vault yet. */
function NEW_VAULT(): any {
  return status({
    initialized: false,
    unlocked: false,
    remaining: null,
    slots: []
  });
}

/** The names of the buttons of a method chooser. */
function methodNames(body: HTMLElement): (string | null)[] {
  return Array.from(body.querySelectorAll('button')).map(
    choice => (choice.firstChild as HTMLElement).textContent
  );
}

function fakeApi(over: Record<string, any> = {}): any {
  return {
    status: jest.fn().mockResolvedValue(status()),
    entries: jest.fn().mockResolvedValue(ENTRIES),
    lock: jest.fn().mockResolvedValue(undefined),
    init: jest.fn().mockResolvedValue(undefined),
    unlockRecovery: jest.fn().mockResolvedValue(status()),
    unlockPasskey: jest.fn().mockResolvedValue(status()),
    unlockPassword: jest.fn().mockResolvedValue(status()),
    add: jest.fn().mockResolvedValue(undefined),
    edit: jest.fn().mockResolvedValue(undefined),
    remove: jest.fn().mockResolvedValue(undefined),
    revealPassword: jest.fn().mockResolvedValue('s3cret-value'),
    generate: jest.fn().mockResolvedValue('generated-pw'),
    addPasskey: jest.fn().mockResolvedValue(undefined),
    removePasskey: jest.fn().mockResolvedValue(undefined),
    replaceRecovery: jest.fn().mockResolvedValue(undefined),
    addMfa: jest.fn().mockResolvedValue(undefined),
    removeMfa: jest.fn().mockResolvedValue(undefined),
    rotate: jest.fn().mockResolvedValue(undefined),
    checkRecovery: jest.fn().mockResolvedValue(undefined),
    challenge: jest.fn().mockResolvedValue(CHALLENGE),
    unlockPair: jest.fn().mockResolvedValue(status()),
    addPair: jest.fn().mockResolvedValue(undefined),
    unlockSeconds: null,
    proven: false,
    ...over
  };
}

async function panelWith(
  api: any,
  extra: Record<string, any> = {}
): Promise<VaultPanel> {
  const panel = new VaultPanel({
    api,
    openSettings: jest.fn(),
    host: HOST,
    ...extra
  });
  Widget.attach(panel, document.body);
  await panel.refresh();
  return panel;
}

function text(panel: VaultPanel): string {
  return panel.node.textContent ?? '';
}

function button(panel: VaultPanel, label: string): HTMLButtonElement {
  const found = Array.from(panel.node.querySelectorAll('button')).find(
    b => b.textContent === label
  );
  if (!found) {
    throw new Error(`no button "${label}" in: ${text(panel)}`);
  }
  return found;
}

/** The header's lock icon: its title changes while it is armed, its place does not. */
function lockIcon(panel: VaultPanel): HTMLButtonElement {
  return panel.node.querySelectorAll<HTMLButtonElement>(
    '.jp-PasskeyVaultPanel-header button'
  )[2];
}

/** Lock from the header: two presses, the second ARM_DELAY_MS after the first. */
function lockVault(panel: VaultPanel): void {
  const armedAt = Date.now();
  const now = jest.spyOn(Date, 'now').mockReturnValue(armedAt);
  lockIcon(panel).click();
  now.mockReturnValue(armedAt + ARM_DELAY_MS);
  lockIcon(panel).click();
  now.mockRestore();
}

/** Press "Add unlock method" in the cog view and choose a method in its dialog. */
function addMethod(panel: VaultPanel, kind: 'passkey' | 'mfa'): void {
  mockChoose.mockResolvedValueOnce(kind);
  button(panel, 'Add unlock method').click();
}

/** Press the header's filter button, which shows the filter field, and return the field. */
function openFilter(panel: VaultPanel): HTMLInputElement {
  (
    panel.node.querySelector('button[title="Filter entries"]') as HTMLElement
  ).click();
  return panel.node.querySelector(
    '.jp-PasskeyVaultPanel-filterInput'
  ) as HTMLInputElement;
}

/**
 * Stub the harmonica's geometry (a 200 px list, a 22 px section) and lay it out, so
 * the open base is 156 px with two sections; a shorter list, or more sections' bands,
 * gives a shorter base, so three sections take 222 px for the same 156 px.
 */
function harmonica(panel: VaultPanel, listHeight = 200): void {
  const list = panel.node.querySelector(
    '.jp-PasskeyVaultPanel-list'
  ) as HTMLElement;
  Object.defineProperty(list, 'clientHeight', {
    value: listHeight,
    configurable: true
  });
  // jsdom lays nothing out: the panel's fractional reads answer from the stubbed sizes.
  list.getBoundingClientRect = () => ({ height: list.clientHeight }) as DOMRect;
  for (const node of Array.from(
    panel.node.querySelectorAll<HTMLElement>(
      '.jp-PasskeyVaultPanel-section, .jp-PasskeyVaultPanel-viewport'
    )
  )) {
    node.getBoundingClientRect = () =>
      ({ height: node.offsetHeight }) as DOMRect;
  }
  for (const section of Array.from(
    panel.node.querySelectorAll<HTMLElement>('.jp-PasskeyVaultPanel-section')
  )) {
    // A band 22 px folded or open, its line inside; the viewport stays jsdom's 0.
    Object.defineProperty(section, 'offsetHeight', {
      value: 22,
      configurable: true
    });
  }
  MessageLoop.sendMessage(panel, Widget.ResizeMessage.UnknownSize);
}

/** The list's category bands. */
function bands(panel: VaultPanel): HTMLButtonElement[] {
  return Array.from(
    panel.node.querySelectorAll<HTMLButtonElement>(
      'button.jp-PasskeyVaultPanel-sectionHeader'
    )
  );
}

/** The list's scrolling category viewports. */
function viewports(panel: VaultPanel): HTMLElement[] {
  return Array.from(
    panel.node.querySelectorAll<HTMLElement>('.jp-PasskeyVaultPanel-viewport')
  );
}

/** One entry in each of three categories, so a fold has a next section. */
function threeCategories(): typeof ENTRIES {
  return [
    { ...ENTRIES[2], name: 'home/one', category: 'home' },
    { ...ENTRIES[0], name: 'infra/one', category: 'infra' },
    { ...ENTRIES[1], name: 'work/one', category: 'work' }
  ];
}

/**
 * Lay the harmonica out as a browser does: the list `list` px, a band `band` px
 * folded or open, its line inside, and a viewport its style height.
 */
function stubLayout(band: number, list: number): jest.SpyInstance {
  const height = (node: Element): number =>
    Number.parseFloat((node as HTMLElement).style.height) || 0;
  return jest
    .spyOn(Element.prototype, 'getBoundingClientRect')
    .mockImplementation(function (this: Element) {
      if (this.classList.contains('jp-PasskeyVaultPanel-list')) {
        return { height: list } as DOMRect;
      }
      if (this.classList.contains('jp-PasskeyVaultPanel-section')) {
        return {
          height:
            band + height(this.querySelector('.jp-PasskeyVaultPanel-viewport')!)
        } as DOMRect;
      }
      return {
        height: this.classList.contains('jp-PasskeyVaultPanel-viewport')
          ? height(this)
          : 0
      } as DOMRect;
    });
}

/** The height of the list's section stack, as stubLayout lays it out. */
function stackHeight(panel: VaultPanel): number {
  return viewports(panel).reduce(
    (sum, v) =>
      sum + (v.parentElement as HTMLElement).getBoundingClientRect().height,
    0
  );
}

/**
 * A wheel event over the panel, as the harmonica's global gesture sees it. A deltaY of
 * 0 after a step is a finger lift.
 */
function wheel(
  panel: VaultPanel,
  deltaY: number,
  deltaMode: number = WheelEvent.DOM_DELTA_PIXEL,
  deltaX = 0,
  timeStamp = Date.now()
): WheelEvent {
  const event = new WheelEvent('wheel', {
    deltaY,
    deltaMode,
    deltaX,
    cancelable: true,
    bubbles: true
  });
  Object.defineProperty(event, 'timeStamp', { value: timeStamp });
  panel.node.dispatchEvent(event);
  return event;
}

/** What stops the rows until a new movement. */
const STOPS: [string, (panel: VaultPanel) => void][] = [
  ['a press', panel => panel.node.dispatchEvent(new MouseEvent('pointerdown'))],
  ['a band click', panel => bands(panel)[1].click()],
  ['a hide', panel => MessageLoop.sendMessage(panel, Widget.Msg.BeforeHide)],
  ['a detach', panel => Widget.detach(panel)],
  [
    'a resize',
    panel => MessageLoop.sendMessage(panel, Widget.ResizeMessage.UnknownSize)
  ],
  ['a redraw', panel => (panel as any)._render()]
];

/**
 * A panel that has seen a lift, so it knows the signal. The list had no height yet, so
 * that swipe moved nothing, and it is over.
 */
async function panelWithLift(
  entries: any[],
  listHeight: number
): Promise<VaultPanel> {
  const panel = await panelWith(
    fakeApi({ entries: jest.fn().mockResolvedValue(entries) })
  );
  wheel(panel, 10);
  wheel(panel, 0);
  await jest.advanceTimersByTimeAsync(1000);
  harmonica(panel, listHeight);
  return panel;
}

/** One entry in each of `count` categories. */
function categories(count: number): any[] {
  return Array.from({ length: count }, (_, n) => ({
    ...ENTRIES[0],
    name: `entry-${n}`,
    category: `category-${n}`
  }));
}

/** Give every list this many px of rows. */
function rows(panel: VaultPanel, height: number): void {
  for (const viewport of viewports(panel)) {
    Object.defineProperty(viewport, 'scrollHeight', {
      value: height,
      configurable: true
    });
  }
}

/** Wheel events as the fixture holds them: [t in ms, deltaY, deltaMode, deltaX]. */
type Events = number[][];

/** The events of trace-1 to trace-40 or second-trace-1 to second-trace-56. */
function recording(id: string): Events {
  return recordings.traces.find(trace => trace.id === id)!.events;
}

/** The same events, with the first deltaY downward (1) or upward (-1). */
function turned(events: Events, dir: number): Events {
  const sign = dir * Math.sign(events[0][1]);
  return events.map(([t, deltaY, ...rest]) => [t, sign * deltaY, ...rest]);
}

/** The first events, then the others, from `ms` after the last one before them. */
function then(before: Events, ms: number, events: Events): Events {
  const from = before[before.length - 1][0] + ms - events[0][0];
  return [...before, ...events.map(([t, ...rest]) => [from + t, ...rest])];
}

/** The events that start a movement, as the reader reads them. */
function starts(events: Events, liftSignal: boolean): number[] {
  const reader = Object.assign(new SwipeReader(), { liftSignal });
  const readings = events.map(([timeStamp, deltaY, deltaMode, deltaX]) =>
    reader.read({ timeStamp, deltaY, deltaMode, deltaX })
  );
  return readings.map((_, at) => at).filter(at => readings[at] === 'new-swipe');
}

/** What the harmonica shows: each list's scroll position and height, and the open ones. */
function shown(panel: VaultPanel) {
  return {
    tops: viewports(panel).map(v => v.scrollTop),
    heights: viewports(panel).map(v => v.style.height),
    open: bands(panel).map(h => h.getAttribute('aria-expanded') === 'true')
  };
}

/**
 * Send events with their own times, the first one 1 s from now, while the fake clock
 * follows. `before` runs right before each event. Returns what the panel showed right
 * before and after each one.
 */
function replay(
  panel: VaultPanel,
  events: Events,
  before: (at: number) => void = () => undefined
) {
  const start = Date.now() + 1000 - events[0][0];
  const log: {
    was: ReturnType<typeof shown>;
    now: ReturnType<typeof shown>;
    event: WheelEvent;
  }[] = [];
  for (const [at, [t, deltaY, deltaMode, deltaX]] of events.entries()) {
    jest.advanceTimersByTime(Math.floor(start + t) - Date.now());
    before(at);
    const was = shown(panel);
    const event = wheel(panel, deltaY, deltaMode, deltaX, start + t);
    log.push({ was, now: shown(panel), event });
  }
  return log;
}

/** Wheel events 16ms apart, as a touchpad sends them; the fake clock moves first. */
async function wheels(
  panel: VaultPanel,
  deltas: number[]
): Promise<WheelEvent[]> {
  const events: WheelEvent[] = [];
  for (const deltaY of deltas) {
    await jest.advanceTimersByTimeAsync(16);
    events.push(wheel(panel, deltaY));
  }
  return events;
}

/**
 * Watch the harmonica's animation frames: every offsetHeight, clientHeight, scrollHeight
 * and scrollTop read of the list, a section, a band or a viewport that follows a
 * height or scroll write inside one frame lands in `late`, and every frame requested
 * and neither run nor cancelled stays in `pending`. `watch` looks for such a read in
 * what it runs, for example a wheel event. Call it after the geometry stubs and with
 * fake timers on; a stub that is a getter keeps answering.
 */
function watchFrames(panel: VaultPanel): {
  late: string[];
  pending: Set<number>;
  ran: () => number;
  most: () => number;
  watch: (run: () => void) => void;
  restore: () => void;
} {
  const late: string[] = [];
  const pending = new Set<number>();
  let ran = 0;
  let most = 0;
  let inFrame = false;
  let wrote = false;
  const nodes = panel.node.querySelectorAll<HTMLElement>(
    '.jp-PasskeyVaultPanel-list, .jp-PasskeyVaultPanel-section, .jp-PasskeyVaultPanel-sectionHeader, .jp-PasskeyVaultPanel-viewport'
  );
  for (const node of Array.from(nodes)) {
    for (const prop of [
      'offsetHeight',
      'clientHeight',
      'scrollHeight'
    ] as const) {
      const own = Object.getOwnPropertyDescriptor(node, prop);
      const value = node[prop];
      Object.defineProperty(node, prop, {
        configurable: true,
        get: () => {
          if (inFrame && wrote) {
            late.push(`${node.className} ${prop}`);
          }
          return own?.get ? own.get.call(node) : value;
        }
      });
    }
  }
  const write = (proto: object, prop: string) => {
    const set = Object.getOwnPropertyDescriptor(proto, prop)!.set!;
    return jest.spyOn(proto as any, prop, 'set').mockImplementation(function (
      this: unknown,
      v: unknown
    ) {
      wrote ||= inFrame;
      set.call(this, v);
    });
  };
  const height = write(CSSStyleDeclaration.prototype, 'height');
  const scroll = write(Element.prototype, 'scrollTop');
  const top = Object.getOwnPropertyDescriptor(
    Element.prototype,
    'scrollTop'
  )!.get!;
  const scrolled = jest
    .spyOn(Element.prototype, 'scrollTop', 'get')
    .mockImplementation(function (this: Element) {
      if (inFrame && wrote) {
        late.push(`${this.className} scrollTop`);
      }
      return top.call(this);
    });
  const watch = (run: () => void) => {
    inFrame = true;
    wrote = false;
    try {
      run();
    } finally {
      inFrame = false;
    }
  };
  const raf = window.requestAnimationFrame;
  const caf = window.cancelAnimationFrame;
  const request = jest
    .spyOn(window, 'requestAnimationFrame')
    .mockImplementation(callback => {
      const id: number = raf(time => {
        pending.delete(id);
        ran += 1;
        watch(() => callback(time));
      });
      pending.add(id);
      most = Math.max(most, pending.size);
      return id;
    });
  const cancel = jest
    .spyOn(window, 'cancelAnimationFrame')
    .mockImplementation(id => {
      pending.delete(id);
      caf(id);
    });
  return {
    late,
    pending,
    ran: () => ran,
    most: () => most,
    watch,
    // The scrollTop spies in reverse order: each puts back what it found.
    restore: () =>
      [height, scrolled, scroll, request, cancel].forEach(spy =>
        spy.mockRestore()
      )
  };
}

const flush = () => new Promise(r => setTimeout(r, 0));

/** The strip under the header while the panel's reads have no connection. */
const LOST: [string, string] = [
  'lost',
  'No connection to the server - retrying.'
];

/** The strip's and the banner's lines, each as its colour and its text. */
function lines(panel: VaultPanel): [string | undefined, string | null][] {
  return Array.from(
    panel.node.querySelectorAll<HTMLElement>(
      '.jp-PasskeyVaultPanel-connection:not([hidden]), .jp-PasskeyVaultPanel-message'
    )
  ).map(l => [
    l.classList.contains('jp-PasskeyVaultPanel-connection')
      ? 'lost'
      : l.dataset.kind,
    l.textContent
  ]);
}

/** What a JupyterLab notification shows of a message (`createContent` in jlab_core). */
const TOAST_LIMIT = 140;

/**
 * The notifications raised and not dismissed since, oldest first, each as its colour
 * and its text. Every one has no timeout, and its text shows whole.
 */
function toasts(): [string, string][] {
  const dismissed = new Set(mockDismiss.mock.calls.map(([id]) => id));
  const raised = (kind: string, mock: jest.Mock) =>
    mock.mock.calls.map(([text, options], i) => ({
      kind,
      text: text as string,
      options,
      id: mock.mock.results[i].value,
      order: mock.mock.invocationCallOrder[i]
    }));
  return [...raised('warn', mockWarning), ...raised('error', mockError)]
    .filter(t => !dismissed.has(t.id))
    .sort((a, b) => a.order - b.order)
    .map(t => {
      expect(t.options).toEqual({ autoClose: false });
      expect(t.text.length).toBeLessThanOrEqual(TOAST_LIMIT);
      return [t.kind, t.text];
    });
}

/** The notifications ingest, answering every post: a success toast posts nothing. */
let mockIngest: jest.SpyInstance;
beforeEach(() => {
  mockIngest = jest
    .spyOn(ServerConnection, 'makeRequest')
    .mockResolvedValue({ ok: true } as any);
});

/** Forget the notifications raised so far, for a test that makes a second panel. */
function clearToasts(): void {
  [mockWarning, mockError, mockDismiss, mockEmit, mockIngest].forEach(m =>
    m.mockClear()
  );
}

/**
 * The success notifications raised, oldest first: each in this tab only, closing after
 * 3 s; none posted to the notifications ingest, which shows a post in every open tab.
 */
function successes(): string[] {
  expect(mockIngest).not.toHaveBeenCalled();
  return mockEmit.mock.calls.map(([message, type, options]) => {
    expect([type, options]).toEqual(['success', { autoClose: 3000 }]);
    return message;
  });
}

/** A passkey that answers with credential AAEC and PRF CQkJ (both base64url). */
function fakePasskey(): jest.Mock {
  const get = jest.fn().mockResolvedValue({
    rawId: new Uint8Array([0, 1, 2]).buffer,
    getClientExtensionResults: () => ({
      prf: { results: { first: new Uint8Array([9, 9, 9]).buffer } }
    })
  });
  Object.defineProperty(navigator, 'credentials', {
    value: { get },
    configurable: true
  });
  return get;
}

afterEach(() => {
  document.body.innerHTML = '';
  window.localStorage.clear();
  jest.clearAllMocks();
});

describe('raiseSuccessToast', () => {
  it('removes the row of a toast the page never showed, once its time is up', async () => {
    jest.useFakeTimers();
    mockEmit.mockReturnValueOnce('toast-hidden');
    raiseSuccessToast('Vault unlocked');
    // Neither the toast nor an open centre is in the page: the observer waits.
    expect(document.getElementById('toast-hidden')).toBeNull();
    expect(document.querySelector('.jp-Notification-Center')).toBeNull();
    expect(mockDismiss).not.toHaveBeenCalled();
    await jest.advanceTimersByTimeAsync(4000);
    expect(mockDismiss).toHaveBeenCalledWith('toast-hidden');
    jest.useRealTimers();
  });
});

// --------------------------------------------------------------------------- //
// slots and ceremonies
// --------------------------------------------------------------------------- //

describe('matchingSlots', () => {
  const slots = [
    { type: 'recovery' as const },
    {
      type: 'passkey' as const,
      cred_id: 'a',
      rp_id: 'example.com',
      prf_salt: 's'
    },
    { type: 'passkey' as const, cred_id: 'b', rp_id: HOST, prf_salt: 's' },
    {
      type: 'passkey' as const,
      cred_id: 'c',
      rp_id: 'other.org',
      prf_salt: 's'
    }
  ];

  it('takes only the most specific RP ID that covers the host', () => {
    expect(matchingSlots(slots, HOST).map(s => s.cred_id)).toEqual(['b']);
  });

  it('accepts a parent domain when that is all there is', () => {
    expect(
      matchingSlots(slots, 'other.example.com').map(s => s.cred_id)
    ).toEqual(['a']);
  });

  it('offers nothing for an unrelated host', () => {
    expect(matchingSlots(slots, 'localhost')).toEqual([]);
  });
});

describe('unlockWithPasskey', () => {
  const get = jest.fn();
  beforeAll(() => {
    Object.defineProperty(navigator, 'credentials', {
      value: { get, create: jest.fn() },
      configurable: true
    });
  });

  it("asks only for this host's credentials, each with its own salt, and sends the PRF to the server", async () => {
    get.mockResolvedValue({
      rawId: new Uint8Array([0, 1, 2]).buffer,
      getClientExtensionResults: () => ({
        prf: { results: { first: new Uint8Array([7, 7]).buffer } }
      })
    });
    const api = fakeApi();
    const s = status();
    s.slots.push({
      type: 'passkey',
      cred_id: 'ZZZZ',
      rp_id: 'elsewhere.org',
      prf_salt: 'eA'
    });
    await unlockWithPasskey(api, s, HOST);
    const options = get.mock.calls[0][0].publicKey;
    expect(options.rpId).toBe(HOST);
    expect(options.allowCredentials).toHaveLength(1);
    expect(Object.keys(options.extensions.prf.evalByCredential)).toEqual([
      'AAEC'
    ]);
    expect(api.unlockPasskey).toHaveBeenCalledWith(
      'AAEC',
      'Bwc',
      null,
      undefined
    );
  });

  it('refuses when no passkey was added for the host', async () => {
    await expect(
      unlockWithPasskey(fakeApi(), status(), 'localhost')
    ).rejects.toThrow('no passkey for localhost - add one with the cog');
  });

  it('refuses an authenticator that returns no PRF', async () => {
    get.mockResolvedValue({
      rawId: new ArrayBuffer(1),
      getClientExtensionResults: () => ({})
    });
    await expect(unlockWithPasskey(fakeApi(), status(), HOST)).rejects.toThrow(
      'no PRF'
    );
  });
});

describe('registerPasskey', () => {
  const create = jest.fn();
  const get = jest.fn();
  beforeAll(() => {
    Object.defineProperty(navigator, 'credentials', {
      value: { get, create },
      configurable: true
    });
  });

  it('creates, waits for the confirm click, then evaluates a PRF and registers the slot', async () => {
    const order: string[] = [];
    create.mockImplementation(async () => {
      order.push('create');
      return { rawId: new Uint8Array([9]).buffer };
    });
    get.mockImplementation(async () => {
      order.push('get');
      return {
        rawId: new Uint8Array([9]).buffer,
        getClientExtensionResults: () => ({
          prf: { results: { first: new Uint8Array([1]).buffer } }
        })
      };
    });
    const api = fakeApi();
    const shown: string[] = [];
    await registerPasskey(
      api,
      '',
      async name => {
        order.push('confirm');
        shown.push(name);
        return true;
      },
      { current: 'recovery words' },
      HOST,
      jest.fn(),
      CHALLENGE
    );
    expect(order).toEqual(['create', 'confirm', 'get']);
    // No name chosen falls back to the hostname, which the confirm step shows.
    expect(shown).toEqual([HOST]);
    const slot = api.addPasskey.mock.calls[0][0];
    expect(slot).toMatchObject({
      cred_id: 'CQ',
      rp_id: HOST,
      label: HOST,
      prf: 'AQ'
    });
    expect(slot.prf_salt).toHaveLength(43);
    // The proof goes with the slot.
    expect(api.addPasskey.mock.calls[0][1]).toEqual({
      current: 'recovery words'
    });
  });

  it('stores the name chosen before the browser created the passkey', async () => {
    create.mockResolvedValue({ rawId: new Uint8Array([9]).buffer });
    get.mockResolvedValue({
      rawId: new Uint8Array([9]).buffer,
      getClientExtensionResults: () => ({
        prf: { results: { first: new Uint8Array([1]).buffer } }
      })
    });
    const api = fakeApi();
    const shown: string[] = [];
    await registerPasskey(
      api,
      'Work laptop',
      async name => {
        shown.push(name);
        return true;
      },
      { current: 'pw' },
      HOST,
      jest.fn(),
      CHALLENGE
    );
    expect(shown).toEqual(['Work laptop']);
    expect(api.addPasskey.mock.calls[0][0].label).toBe('Work laptop');
    // The OS passkey manager can tell the credentials apart by host and date.
    const user = create.mock.calls[0][0].publicKey.user;
    expect(user.name).toMatch(
      new RegExp(
        `^JupyterLab vault - \\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2} UTC - ${HOST}$`
      )
    );
  });

  it('says the created passkey is unused when any step after create stops, by the time in its name', async () => {
    create.mockResolvedValue({ rawId: new Uint8Array([9]).buffer });
    const api = fakeApi();
    // Declined at the confirm step ...
    const refused = registerPasskey(
      api,
      'x',
      async () => false,
      { current: 'pw' },
      HOST,
      jest.fn(),
      CHALLENGE
    );
    await expect(refused).rejects.toThrow(
      unused('adding the passkey was cancelled')
    );
    // The time the passkey manager lists in the name, so a same-day retry differs.
    const user = create.mock.calls[0][0].publicKey.user.name as string;
    const at = user.match(/ - (.+ UTC) - /)![1];
    await expect(refused).rejects.toThrow(
      `adding the passkey was cancelled; delete the unused passkey dated ${at}`
    );
    // ... or the second passkey prompt dismissed.
    get.mockRejectedValue(new DOMException('x', 'NotAllowedError'));
    await expect(
      registerPasskey(
        api,
        'x',
        async () => true,
        { current: 'pw' },
        HOST,
        jest.fn(),
        CHALLENGE
      )
    ).rejects.toThrow(
      unused('the passkey request was cancelled or not allowed')
    );
    expect(api.addPasskey).not.toHaveBeenCalled();
  });

  it('cuts a long reason, never the time, in the line for a notification, and gives the CLI the whole reason', async () => {
    create.mockResolvedValue({ rawId: new Uint8Array([9]).buffer });
    get.mockResolvedValue({
      rawId: new Uint8Array([9]).buffer,
      getClientExtensionResults: () => ({
        prf: { results: { first: new Uint8Array([1]).buffer } }
      })
    });
    const api = fakeApi({
      addPasskey: jest
        .fn()
        .mockRejectedValue(new VaultError(403, TOO_MANY_CODES))
    });
    const e = await registerPasskey(
      api,
      'x',
      async () => true,
      { code: '123456' },
      HOST,
      jest.fn(),
      CHALLENGE
    ).catch(x => x);
    expect(e.message).toMatch(unused(TOO_MANY_CODES));
    expect(e.short).toMatch(
      /^too many wrong codes - .+…; delete the unused passkey dated \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$/
    );
    // The panel's full stop makes it 140.
    expect(e.short).toHaveLength(139);
  });

  describe('the request to remove a passkey no slot holds', () => {
    const signal = jest.fn();
    beforeEach(() => {
      Object.defineProperty(globalThis, 'PublicKeyCredential', {
        value: { signalUnknownCredential: signal },
        configurable: true
      });
      Object.defineProperty(navigator, 'credentials', {
        value: { get, create },
        configurable: true
      });
      create.mockResolvedValue({ rawId: new Uint8Array([9]).buffer });
      get.mockResolvedValue({
        rawId: new Uint8Array([9]).buffer,
        getClientExtensionResults: () => ({
          prf: { results: { first: new Uint8Array([1]).buffer } }
        })
      });
    });
    afterEach(() => {
      delete (globalThis as any).PublicKeyCredential;
      signal.mockReset();
    });

    const register = (api: any, confirm = true) =>
      registerPasskey(
        api,
        'x',
        async () => confirm,
        { current: 'pw' },
        HOST,
        jest.fn(),
        CHALLENGE
      );

    it('is sent when no slot request went out, and the line then leaves out the passkey', async () => {
      signal.mockResolvedValue(undefined);
      const api = fakeApi();
      await expect(register(api, false)).rejects.toThrow(
        /^adding the passkey was cancelled$/
      );
      expect(signal).toHaveBeenCalledWith({ rpId: HOST, credentialId: 'CQ' });
      expect(api.addPasskey).not.toHaveBeenCalled();
    });

    it('is sent after a 4xx answer to the slot request, which stored nothing', async () => {
      signal.mockResolvedValue(undefined);
      const api = fakeApi({
        addPasskey: jest
          .fn()
          .mockRejectedValue(new VaultError(403, 'wrong recovery passphrase'))
      });
      await expect(register(api)).rejects.toThrow(
        /^wrong recovery passphrase$/
      );
      expect(signal).toHaveBeenCalledTimes(1);
    });

    it('is sent when Password and passkey is declined, and the line names the ways in', async () => {
      signal.mockResolvedValue(undefined);
      noPrfBrowser();
      answerDialogs({
        'Name the new passkey': true,
        'Confirm the new passkey': true,
        'Add password and passkey': 'Decline'
      });
      const api = fakeApi();
      await expect(
        registerWithProof(api, { current: 'pw' }, '', HOST)
      ).rejects.toThrow(new RegExp(`^${literally(NO_PRF)}$`));
      expect(signal).toHaveBeenCalledWith({ rpId: HOST, credentialId: 'CQ' });
      expect(api.addPair).not.toHaveBeenCalled();
    });

    it('keeps the passkey in the line when the browser refuses the request', async () => {
      signal.mockRejectedValue(new DOMException('x', 'SecurityError'));
      await expect(register(fakeApi(), false)).rejects.toThrow(
        unused('adding the passkey was cancelled')
      );
      expect(signal).toHaveBeenCalledTimes(1);
    });

    it.each<[string, unknown]>([
      ['a lost answer', new NoAnswer()],
      ['a page in place of the answer', new NoAnswer(200)],
      ['a gateway status', new NoAnswer(504)],
      ['a 5xx answer', new VaultError(500, 'vault passkeys failed: OSError')]
    ])(
      'is never sent after %s to the slot request, which may have stored it',
      async (_what, failure) => {
        signal.mockResolvedValue(undefined);
        const api = fakeApi({
          addPasskey: jest.fn().mockRejectedValue(failure)
        });
        await expect(register(api)).rejects.toThrow(MAYBE_ADDED);
        expect(signal).not.toHaveBeenCalled();
      }
    );

    it("is sent after the hub's 424 to the slot request, which never reached the vault", async () => {
      signal.mockResolvedValue(undefined);
      const api = fakeApi({
        addPasskey: jest.fn().mockRejectedValue(new NoAnswer(424))
      });
      await expect(register(api)).rejects.toThrow(
        'No connection to the server'
      );
      expect(signal).toHaveBeenCalledTimes(1);
    });
  });
});

it('names localhost as a place on the computer that runs JupyterLab, and every passkey hostname', () => {
  const slot = (rp: string) => ({
    type: 'passkey' as const,
    cred_id: rp,
    rp_id: rp,
    prf_salt: 'c2FsdA'
  });
  expect(
    ipAddressAdvice([
      { type: 'recovery' },
      slot('localhost'),
      slot('lab.example.com'),
      slot('localhost')
    ])
  ).toBe(
    'an IP address cannot hold a passkey - open JupyterLab at localhost (when it runs on this computer) or lab.example.com'
  );
});

it('describes a cancelled WebAuthn request in words', () => {
  expect(describeFailure(new DOMException('x', 'NotAllowedError'))).toBe(
    'the passkey request was cancelled or not allowed'
  );
  expect(describeFailure(new VaultError(423, 'the vault is locked'))).toBe(
    'the vault is locked'
  );
});

// --------------------------------------------------------------------------- //
// the panel
// --------------------------------------------------------------------------- //

describe('VaultPanel', () => {
  it('offers Create vault when there is none', async () => {
    const panel = await panelWith(
      fakeApi({
        status: jest.fn().mockResolvedValue(
          status({
            initialized: false,
            unlocked: false,
            remaining: null,
            slots: []
          })
        )
      })
    );
    // The button alone: the vault file path is in the cog view.
    expect(panel.node.querySelector('.jp-PasskeyVaultPanel-hint')).toBeNull();
    expect(button(panel, 'Create vault')).toBeTruthy();
  });

  it('creates a vault: recovery passphrase twice, the choice of a method, then a passkey', async () => {
    mockAskSecret.mockResolvedValue({
      accepted: true,
      value: 'recovery words'
    });
    const create = jest
      .fn()
      .mockResolvedValue({ rawId: new Uint8Array([9]).buffer });
    const get = jest.fn().mockResolvedValue({
      rawId: new Uint8Array([9]).buffer,
      getClientExtensionResults: () => ({
        prf: { results: { first: new Uint8Array([1]).buffer } }
      })
    });
    Object.defineProperty(navigator, 'credentials', {
      value: { get, create },
      configurable: true
    });
    answerDialogs({
      'Add unlock method': ['passkey'],
      'Name the new passkey': true,
      'Confirm the new passkey': true
    });
    const api = fakeApi({ status: jest.fn().mockResolvedValue(NEW_VAULT()) });
    const panel = await panelWith(api);
    button(panel, 'Create vault').click();
    await flush();
    await flush();
    expect(mockAskSecret).toHaveBeenCalledWith(
      'Choose a recovery passphrase and store it offline - it opens the vault when no other method can',
      2,
      'Create vault'
    );
    expect(api.init).toHaveBeenCalledWith('recovery words');
    // The choice comes after the vault exists, and before any passkey is made.
    expect(api.init.mock.invocationCallOrder[0]).toBeLessThan(
      mockLaunch.mock.invocationCallOrder[0]
    );
    expect(methodNames(mockLaunch.mock.calls[0][0].options.body.node)).toEqual([
      'Passkey',
      'Password and authenticator app',
      'Later'
    ]);
    // The passphrase just chosen is the proof: no second prompt for it.
    expect(mockAskSecret).toHaveBeenCalledTimes(1);
    expect(api.addPasskey.mock.calls[0][1]).toEqual({
      current: 'recovery words'
    });
    expect(lines(panel)).toEqual([]);
    expect(successes()).toEqual(['Vault created']);
  });

  it('adds the password and authenticator app at creation, with the passphrase as the proof', async () => {
    mockAskSecret
      .mockResolvedValueOnce({ accepted: true, value: 'recovery words' })
      .mockResolvedValueOnce({ accepted: true, value: 'a long password' });
    answerDialogs(
      {
        'Add unlock method': ['mfa'],
        'Add password and authenticator app': true
      },
      '123456'
    );
    const api = fakeApi({ status: jest.fn().mockResolvedValue(NEW_VAULT()) });
    const panel = await panelWith(api);
    button(panel, 'Create vault').click();
    await flush();
    await flush();
    await flush();
    expect(mockAskSecret).toHaveBeenCalledTimes(2);
    expect(mockAskSecret.mock.calls[1]).toEqual([
      'Enter the new unlock password, at least 12 characters',
      2,
      'Add password and authenticator app',
      { minLength: 12 }
    ]);
    expect(api.addMfa).toHaveBeenCalledWith(
      'a long password',
      expect.any(String),
      '123456',
      { current: 'recovery words' }
    );
    expect(lines(panel)).toEqual([]);
    expect(successes()).toEqual(['Vault created']);
    mockAskSecret.mockReset();
  });

  it.each([
    ['Later', ['later']],
    ['Escape', []]
  ])(
    'ends the creation on %s: the vault stays created and open, with no failure line',
    async (_, pressed) => {
      const create = jest.fn();
      Object.defineProperty(navigator, 'credentials', {
        value: { get: jest.fn(), create },
        configurable: true
      });
      mockAskSecret.mockResolvedValue({
        accepted: true,
        value: 'recovery words'
      });
      answerDialogs({ 'Add unlock method': pressed });
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValueOnce(NEW_VAULT())
          .mockResolvedValue(status({ slots: [{ type: 'recovery' }] }))
      });
      const panel = await panelWith(api);
      button(panel, 'Create vault').click();
      await flush();
      await flush();
      expect(api.init).toHaveBeenCalledTimes(1);
      expect(mockLaunch).toHaveBeenCalledTimes(1);
      expect(create).not.toHaveBeenCalled();
      expect(api.addPasskey).not.toHaveBeenCalled();
      expect(api.addMfa).not.toHaveBeenCalled();
      expect(lines(panel)).toEqual([]);
      expect(successes()).toEqual(['Vault created']);
      mockAskSecret.mockReset();
    }
  );

  describe('a method step of Create that stops', () => {
    /**
     * Create with `dialogs` answered. `typed` answers the new unlock password. Returns
     * the line each opening of the choice showed, null for none.
     */
    const creating = async (
      dialogs: Record<string, boolean | string | string[]>,
      over: Record<string, any> = {},
      typed = { accepted: true, value: 'a long password' } as {
        accepted: boolean;
        value: string | null;
      }
    ): Promise<{ api: any; panel: VaultPanel; notes: (string | null)[] }> => {
      mockAskSecret
        .mockResolvedValueOnce({ accepted: true, value: 'recovery words' })
        .mockResolvedValueOnce(typed);
      answerDialogs(dialogs, '123456');
      const api = fakeApi({
        status: jest.fn().mockResolvedValue(NEW_VAULT()),
        ...over
      });
      const panel = await panelWith(api);
      button(panel, 'Create vault').click();
      await flush();
      await flush();
      await flush();
      const notes = mockLaunch.mock.calls
        .filter(([dialog]) => dialog.options.title === 'Add unlock method')
        .map(([dialog]) => {
          const first = dialog.options.body.node.firstChild;
          return first.tagName === 'BUTTON' ? null : first.textContent;
        });
      return { api, panel, notes };
    };

    afterEach(() => {
      mockAskSecret.mockReset();
    });

    it('opens the choice again when the naming dialog is cancelled', async () => {
      const create = jest.fn();
      Object.defineProperty(navigator, 'credentials', {
        value: { get: jest.fn(), create },
        configurable: true
      });
      const { api, panel, notes } = await creating({
        'Add unlock method': ['passkey', 'later']
      });
      expect(notes).toEqual([null, 'Adding the passkey was cancelled.']);
      expect(create).not.toHaveBeenCalled();
      expect(api.init).toHaveBeenCalledTimes(1);
      // The passphrase stays the proof: the second round asks no prompt for it.
      expect(mockAskSecret).toHaveBeenCalledTimes(1);
      expect(lines(panel)).toEqual([]);
      expect(successes()).toEqual(['Vault created']);
    });

    it('opens the choice again when the passkey prompt is dismissed', async () => {
      Object.defineProperty(navigator, 'credentials', {
        value: {
          get: jest.fn(),
          create: jest
            .fn()
            .mockRejectedValue(new DOMException('x', 'NotAllowedError'))
        },
        configurable: true
      });
      const { notes, panel } = await creating({
        'Add unlock method': ['passkey', 'later'],
        'Name the new passkey': true
      });
      expect(notes).toEqual([
        null,
        'The passkey request was cancelled or not allowed.'
      ]);
      expect(lines(panel)).toEqual([]);
      expect(successes()).toEqual(['Vault created']);
    });

    it('offers Password and passkey for a passkey with no PRF, names it unused when declined, and the other method works from there', async () => {
      noPrfBrowser();
      const { api, notes } = await creating({
        'Add unlock method': ['passkey', 'mfa'],
        'Name the new passkey': true,
        'Confirm the new passkey': true,
        'Add password and passkey': 'Decline',
        'Add password and authenticator app': true
      });
      expect(notes).toEqual([
        null,
        expect.stringMatching(
          /^No PRF - passkey not added; use another passkey or Password and authenticator app; delete the unused passkey dated .+ UTC\.$/
        )
      ]);
      expect(api.addPasskey).not.toHaveBeenCalled();
      expect(api.addPair).not.toHaveBeenCalled();
      expect(api.addMfa.mock.calls[0][3]).toEqual({
        current: 'recovery words'
      });
    });

    it('opens the choice again when the new unlock password is cancelled', async () => {
      const { api, notes } = await creating(
        { 'Add unlock method': ['mfa', 'later'] },
        {},
        { accepted: false, value: null }
      );
      expect(notes).toEqual([
        null,
        'Adding the password and authenticator app was cancelled.'
      ]);
      expect(api.addMfa).not.toHaveBeenCalled();
      // A cancelled password ends the step before the app dialog opens.
      expect(
        mockLaunch.mock.calls.map(([dialog]) => dialog.options.title)
      ).not.toContain('Add password and authenticator app');
    });

    it('opens the choice again when the app dialog is cancelled', async () => {
      const { api, notes } = await creating({
        'Add unlock method': ['mfa', 'later']
      });
      expect(notes).toEqual([
        null,
        'Adding the password and authenticator app was cancelled.'
      ]);
      expect(api.addMfa).not.toHaveBeenCalled();
    });

    it('opens the choice again with the reason when the server refuses the pair', async () => {
      const { notes } = await creating(
        {
          'Add unlock method': ['mfa', 'later'],
          'Add password and authenticator app': true
        },
        {
          addMfa: jest
            .fn()
            .mockRejectedValue(new VaultError(403, 'wrong recovery passphrase'))
        }
      );
      expect(notes).toEqual([
        null,
        'Wrong recovery passphrase; the authenticator entry is unused - delete it in the app.'
      ]);
    });
  });

  it('draws the sidebar icon in the colour of the other icons only while a vault exists', async () => {
    const none = await panelWith(
      fakeApi({
        status: jest.fn().mockResolvedValue(
          status({
            initialized: false,
            unlocked: false,
            remaining: null,
            slots: []
          })
        )
      })
    );
    // JupyterLab's lockIcon: one shade dimmer, which reads as inactive.
    expect((none.title.icon as any)._options).toBeUndefined();
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValue(status({ unlocked: false, remaining: null }))
    });
    const locked = await panelWith(api);
    expect((locked.title.icon as any)._options.name).toBe(
      'jupyterlab-vault-extension:vault'
    );
    // A vault that is gone at the next read dims the icon again.
    api.status.mockResolvedValue(
      status({
        initialized: false,
        unlocked: false,
        remaining: null,
        slots: []
      })
    );
    await locked.refresh();
    expect((locked.title.icon as any)._options).toBeUndefined();
  });

  it('says an IP address cannot hold a passkey, and where to open JupyterLab instead', async () => {
    // Jupyter prints http://127.0.0.1:8888 at start; a passkey needs a domain name.
    const ip = '127.0.0.1';
    // The vault has a passkey for HOST: that is where to go.
    const there = `an IP address cannot hold a passkey - open JupyterLab at ${HOST}`;
    await expect(unlockWithPasskey(fakeApi(), status(), ip)).rejects.toThrow(
      there
    );
    const locked = await panelWith(
      fakeApi({
        status: jest
          .fn()
          .mockResolvedValue(status({ unlocked: false, remaining: null }))
      }),
      { host: ip }
    );
    expect(text(locked)).toContain(
      `An IP address cannot hold a passkey - open JupyterLab at ${HOST}.`
    );
    locked.dispose();
    const panel = await panelWith(fakeApi(), { host: ip });
    (
      panel.node.querySelector(
        'button[title="Vault settings and security"]'
      ) as HTMLElement
    ).click();
    // The dialog that offers the kinds says why a passkey cannot be chosen here.
    button(panel, 'Add unlock method').click();
    expect(mockChoose.mock.calls[0][0].passkey).toEqual({
      unavailable: `An IP address cannot hold a passkey - open JupyterLab at ${HOST}.`
    });
  });

  it('creates a vault at an IP address without a passkey step, saying so first', async () => {
    const create = jest.fn();
    Object.defineProperty(navigator, 'credentials', {
      value: { create, get: jest.fn() },
      configurable: true
    });
    mockAskSecret.mockResolvedValue({
      accepted: true,
      value: 'recovery words'
    });
    const api = fakeApi({
      status: jest.fn().mockResolvedValue(
        status({
          initialized: false,
          unlocked: false,
          remaining: null,
          slots: []
        })
      )
    });
    const panel = await panelWith(api, { host: '192.168.1.10' });
    // No passkey anywhere yet: the hostname, or localhost on this computer.
    expect(text(panel)).toContain(
      'An IP address cannot hold a passkey - open by hostname over HTTPS, or at localhost.'
    );
    answerDialogs({ 'Add unlock method': ['later'] });
    button(panel, 'Create vault').click();
    await flush();
    await flush();
    expect(api.init).toHaveBeenCalledWith('recovery words');
    expect(create).not.toHaveBeenCalled();
    // Passkey is not offered: the other choices stay.
    expect(methodNames(mockLaunch.mock.calls[0][0].options.body.node)).toEqual([
      'Password and authenticator app',
      'Later'
    ]);
    expect(lines(panel)).toEqual([]);
    expect(successes()).toEqual(['Vault created']);
  });

  it('raises the success notification beside a read that fails after the action', async () => {
    const api = fakeApi();
    const panel = await panelWith(api);
    (
      panel.node.querySelector(
        'button[title="Vault settings and security"]'
      ) as HTMLElement
    ).click();
    api.status.mockRejectedValue(new NoAnswer());
    const remove = () =>
      panel.node.querySelector(
        '[data-focus-key="passkey:AAEC"]'
      ) as HTMLButtonElement;
    const now = jest.spyOn(Date, 'now').mockReturnValue(1000);
    remove().click();
    now.mockReturnValue(1000 + ARM_DELAY_MS);
    remove().click();
    now.mockRestore();
    await flush();
    await flush();
    expect(api.removePasskey).toHaveBeenCalledWith('AAEC');
    expect(lines(panel)).toEqual([LOST]);
    expect(successes()).toEqual(['Passkey removed']);
  });

  it('shows why a passkey without a PRF cannot unlock, not a lost answer', async () => {
    // Refused in the page before any request: the reason is the useful line.
    Object.defineProperty(navigator, 'credentials', {
      value: {
        get: jest.fn().mockResolvedValue({
          rawId: new Uint8Array([0, 1, 2]).buffer,
          getClientExtensionResults: () => ({})
        }),
        create: jest.fn()
      },
      configurable: true
    });
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValue(status({ unlocked: false, remaining: null }))
    });
    const panel = await panelWith(api);
    button(panel, 'Unlock with passkey').click();
    await flush();
    await flush();
    expect(api.unlockPasskey).not.toHaveBeenCalled();
    expect(lines(panel)).toEqual([]);
    expect(toasts()).toEqual([
      ['error', 'No PRF - this passkey cannot unlock the vault.']
    ]);
  });

  it('says an action answered by a proxy page is not confirmed while the server cannot be read', async () => {
    // JupyterHub answers an action for a stopped server with a page, a read with JSON.
    const api = fakeApi({
      lock: jest
        .fn()
        .mockRejectedValue(
          new VaultError(
            403,
            'the vault did not answer (HTTP 403) - reload or restart'
          )
        )
    });
    const panel = await panelWith(api);
    api.status.mockRejectedValue(new NoAnswer(424));
    lockVault(panel);
    await flush();
    await flush();
    // The failed read's line stays in the panel; the action's outcome is a notification.
    expect(lines(panel)).toEqual([LOST]);
    expect(toasts()).toEqual([['error', NOT_CONFIRMED]]);
  });

  it('keeps the reason of a refusal made in the page while the server cannot be read', async () => {
    Object.defineProperty(navigator, 'credentials', {
      value: {
        get: jest.fn().mockResolvedValue({
          rawId: new Uint8Array([0, 1, 2]).buffer,
          getClientExtensionResults: () => ({})
        }),
        create: jest.fn()
      },
      configurable: true
    });
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValue(status({ unlocked: false, remaining: null }))
    });
    const panel = await panelWith(api);
    // The press reads the state first; from then on the server cannot be read.
    api.status.mockResolvedValueOnce(
      status({ unlocked: false, remaining: null })
    );
    api.status.mockRejectedValue(new NoAnswer());
    button(panel, 'Unlock with passkey').click();
    await flush();
    await flush();
    expect(api.unlockPasskey).not.toHaveBeenCalled();
    expect(lines(panel)).toEqual([LOST]);
    expect(toasts()).toEqual([
      ['error', 'No PRF - this passkey cannot unlock the vault.']
    ]);
  });

  it('keeps the reason of a browser error while the server cannot be read', async () => {
    Object.defineProperty(navigator, 'credentials', {
      value: {
        get: jest
          .fn()
          .mockRejectedValue(new DOMException('x', 'SecurityError')),
        create: jest.fn()
      },
      configurable: true
    });
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValue(status({ unlocked: false, remaining: null }))
    });
    const panel = await panelWith(api);
    // The press reads the state first; from then on the server cannot be read.
    api.status.mockResolvedValueOnce(
      status({ unlocked: false, remaining: null })
    );
    api.status.mockRejectedValue(new NoAnswer());
    button(panel, 'Unlock with passkey').click();
    await flush();
    await flush();
    const [toast] = toasts();
    expect(toast[0]).toBe('error');
    expect(toast[1]).toMatch(/^The passkey request failed/);
  });

  it('shows a failed Refresh in the panel and leaves an older warning in its notification', async () => {
    Object.defineProperty(navigator, 'credentials', {
      value: {
        get: jest
          .fn()
          .mockRejectedValue(new DOMException('x', 'NotAllowedError')),
        create: jest.fn()
      },
      configurable: true
    });
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValue(status({ unlocked: false, remaining: null }))
    });
    const panel = await panelWith(api);
    button(panel, 'Unlock with passkey').click();
    await flush();
    await flush();
    // Later, the server stops answering and Refresh is clicked.
    api.status.mockRejectedValue(new NoAnswer());
    await panel.refresh();
    expect(lines(panel)).toEqual([LOST]);
    expect(toasts()).toEqual([
      ['warn', 'The passkey request was cancelled or not allowed.']
    ]);
  });

  it('says an action was not confirmed when it fails while the server cannot be read, and keeps that once the server answers', async () => {
    const gone = new NoAnswer();
    const api = fakeApi({ lock: jest.fn().mockRejectedValue(gone) });
    const panel = await panelWith(api);
    api.status.mockRejectedValue(gone);
    lockVault(panel);
    await flush();
    await flush();
    const notDone = ['error', NOT_CONFIRMED];
    expect(lines(panel)).toEqual([LOST]);
    expect(toasts()).toEqual([notDone]);
    api.status.mockResolvedValue(status());
    await panel.refresh();
    expect(lines(panel)).toEqual([]);
    expect(toasts()).toEqual([notDone]);
  });

  describe('a lost connection', () => {
    const strip = (panel: VaultPanel): HTMLElement =>
      panel.node.querySelector(
        '.jp-PasskeyVaultPanel-connection'
      ) as HTMLElement;
    const refreshButton = (panel: VaultPanel): HTMLElement =>
      panel.node.querySelector('button[title="Refresh"]') as HTMLElement;

    it('shows one strip between the header and the status line, in the list and in the settings, and nothing before', async () => {
      const api = fakeApi();
      const panel = await panelWith(api);
      expect(strip(panel).getAttribute('role')).toBe('status');
      expect(strip(panel).hidden).toBe(true);
      expect(strip(panel).textContent).toBe('');
      api.status.mockRejectedValue(new NoAnswer());
      await panel.refresh();
      expect(lines(panel)).toEqual([LOST]);
      expect(strip(panel).previousElementSibling?.className).toBe(
        'jp-PasskeyVaultPanel-header'
      );
      expect(strip(panel).nextElementSibling?.className).toBe(
        'jp-PasskeyVaultPanel-status'
      );
      (
        panel.node.querySelector(
          'button[title="Vault settings and security"]'
        ) as HTMLElement
      ).click();
      expect(lines(panel)).toEqual([LOST]);
    });

    it("shows a refused read's own words below the list, and no strip", async () => {
      const api = fakeApi();
      const panel = await panelWith(api);
      api.status.mockRejectedValue(new NoAnswer());
      await panel.refresh();
      const refused = await notTheVault(403);
      api.status.mockRejectedValue(refused);
      await (panel as any)._tick();
      expect(lines(panel)).toEqual([
        ['error', 'the vault did not answer (HTTP 403) - reload or restart']
      ]);
      expect(strip(panel).hidden).toBe(true);
      expect(
        panel.node.lastElementChild?.querySelector(
          '.jp-PasskeyVaultPanel-message'
        )
      ).not.toBeNull();
    });

    it('asks at once on Refresh, keeps the rows and the strip with no answer, and removes the strip with one', async () => {
      const api = fakeApi();
      const panel = await panelWith(api);
      const drawn = panel.node.querySelectorAll(
        '.jp-PasskeyVaultPanel-rowLine'
      ).length;
      expect(drawn).toBe(ENTRIES.length);
      const click = async (): Promise<void> => {
        const before = api.status.mock.calls.length;
        refreshButton(panel).click();
        expect(api.status.mock.calls.length).toBe(before + 1);
        await flush();
        expect(
          panel.node.querySelectorAll('.jp-PasskeyVaultPanel-rowLine').length
        ).toBe(drawn);
      };
      api.status.mockRejectedValue(new NoAnswer());
      await click();
      expect(lines(panel)).toEqual([LOST]);
      await click();
      expect(lines(panel)).toEqual([LOST]);
      api.status.mockResolvedValue(status());
      await click();
      expect(lines(panel)).toEqual([]);
      expect(strip(panel).hidden).toBe(true);
    });

    it('is not brought back by an older read that fails after a newer one was answered', async () => {
      const api = fakeApi();
      const panel = await panelWith(api);
      const held = (mock: jest.Mock): ((e: Error) => void) => {
        let fail: (e: Error) => void = () => undefined;
        mock.mockReturnValueOnce(new Promise((_, reject) => (fail = reject)));
        return e => fail(e);
      };
      // A poll's state read.
      const failPoll = held(api.status);
      const poll = (panel as any)._tick();
      await panel.refresh();
      failPoll(new NoAnswer());
      await poll;
      expect(lines(panel)).toEqual([]);
      // A Refresh whose state was answered and whose entry list was not.
      const failEntries = held(api.entries);
      const older = panel.refresh();
      await flush();
      await panel.refresh();
      failEntries(new NoAnswer());
      await older;
      expect(lines(panel)).toEqual([]);
      // A newer read the server refused was answered too: its words stay.
      const failLast = held(api.status);
      const last = (panel as any)._tick();
      const refused = await notTheVault(403);
      api.status.mockRejectedValueOnce(refused);
      await panel.refresh();
      failLast(new NoAnswer());
      await last;
      expect(lines(panel)).toEqual([['error', refused.message]]);
    });

    it('reads the entries again, once, after a list that failed behind a newer answer', async () => {
      const api = fakeApi();
      const panel = await panelWith(api);
      let fail: (e: Error) => void = () => undefined;
      api.entries.mockReturnValueOnce(
        new Promise((_, reject) => (fail = reject))
      );
      const older = panel.refresh();
      await flush();
      await (panel as any)._tick();
      fail(new NoAnswer());
      await older;
      expect(lines(panel)).toEqual([]);
      api.entries.mockClear();
      await (panel as any)._tick();
      expect(api.entries).toHaveBeenCalledTimes(1);
      await (panel as any)._tick();
      expect(api.entries).toHaveBeenCalledTimes(1);
      expect(lines(panel)).toEqual([]);
    });

    it('measures the section heights again when it appears and when it goes', async () => {
      const api = fakeApi();
      let layout = stubLayout(22, 200);
      try {
        const panel = await panelWith(api);
        expect(viewports(panel)[0].style.height).toBe('156px');
        // The strip takes 26 px of the list.
        layout.mockRestore();
        layout = stubLayout(22, 174);
        api.status.mockRejectedValueOnce(new NoAnswer());
        await (panel as any)._tick();
        expect(lines(panel)).toEqual([LOST]);
        expect(viewports(panel)[0].style.height).toBe('130px');
        layout.mockRestore();
        layout = stubLayout(22, 200);
        await (panel as any)._tick();
        expect(lines(panel)).toEqual([]);
        expect(viewports(panel)[0].style.height).toBe('156px');
      } finally {
        layout.mockRestore();
      }
    });

    it('finishes a fold it appears in, in the space it leaves', async () => {
      jest.useFakeTimers();
      try {
        const api = fakeApi();
        const panel = await panelWith(api);
        harmonica(panel);
        const list = panel.node.querySelector(
          '.jp-PasskeyVaultPanel-list'
        ) as HTMLElement;
        const [home] = viewports(panel);
        Object.defineProperty(home, 'scrollHeight', {
          value: 500,
          configurable: true
        });
        home.scrollTop = 500 - 156;
        wheel(panel, 100);
        wheel(panel, 100);
        await jest.advanceTimersByTimeAsync(100);
        expect((panel as any)._folding).toBe(true);
        Object.defineProperty(list, 'clientHeight', {
          value: 174,
          configurable: true
        });
        api.status.mockRejectedValue(new NoAnswer());
        await (panel as any)._tick();
        expect(lines(panel)).toEqual([LOST]);
        await jest.advanceTimersByTimeAsync(400);
        expect(viewports(panel).map(v => v.style.height)).toEqual([
          '0px',
          '130px'
        ]);
        panel.dispose();
      } finally {
        jest.useRealTimers();
      }
    });

    it.each<[string, number, string]>([
      ['no answer', 0, NOT_CONFIRMED],
      ['a page in place of the answer', 200, NOT_CONFIRMED],
      ['a gateway status', 504, NOT_CONFIRMED],
      [
        "the hub's 424, which never reached the vault",
        424,
        'No connection to the server.'
      ]
    ])('says of an action that got %s', async (_what, code, said) => {
      const api = fakeApi({
        lock: jest.fn().mockRejectedValue(new NoAnswer(code))
      });
      const panel = await panelWith(api);
      lockVault(panel);
      await flush();
      await flush();
      expect(lines(panel)).toEqual([]);
      expect(toasts()).toEqual([['error', said]]);
    });

    it.each([
      [504, 2],
      [424, 1]
    ])(
      'reads whether a Create landed after a %i only when it can have',
      async (code, reads) => {
        mockAskSecret.mockResolvedValue({ accepted: true, value: 'words' });
        const api = fakeApi({
          status: jest.fn().mockResolvedValue(
            status({
              initialized: false,
              unlocked: false,
              remaining: null,
              slots: []
            })
          ),
          init: jest.fn().mockRejectedValue(new NoAnswer(code))
        });
        const panel = await panelWith(api);
        api.status.mockClear();
        button(panel, 'Create vault').click();
        await flush();
        await flush();
        // The panel's own read when the action ends is one of them.
        expect(api.status).toHaveBeenCalledTimes(reads);
        expect(toasts()).toEqual([
          [
            'error',
            code === 424 ? 'No connection to the server.' : CREATE_NOT_CONFIRMED
          ]
        ]);
        mockAskSecret.mockReset();
      }
    );
  });

  it('shows the locked view with passkey and recovery unlock', async () => {
    const panel = await panelWith(
      fakeApi({
        status: jest
          .fn()
          .mockResolvedValue(status({ unlocked: false, remaining: null }))
      })
    );
    expect(text(panel)).toContain('Locked');
    expect(button(panel, 'Unlock with passkey').classList).toContain(
      'jp-mod-accept'
    );
    // The fallback is a link: a button element without the button look.
    expect(button(panel, 'Use recovery passphrase').className).toBe(
      'jp-PasskeyVaultPanel-link'
    );
  });

  it('offers only the recovery passphrase link when no passkey matches this host', async () => {
    const panel = await panelWith(
      fakeApi({
        status: jest.fn().mockResolvedValue(
          status({
            unlocked: false,
            remaining: null,
            slots: [{ type: 'recovery' }]
          })
        )
      })
    );
    expect(() => button(panel, 'Unlock with passkey')).toThrow();
    expect(button(panel, 'Use recovery passphrase').className).toBe(
      'jp-PasskeyVaultPanel-link'
    );
    // Exactly the line, with no advice appended.
    expect(
      panel.node.querySelector('.jp-PasskeyVaultPanel-hint')?.textContent
    ).toBe('No passkey configured');
  });

  it('shows a dismissed passkey prompt as a warning, not an error', async () => {
    Object.defineProperty(navigator, 'credentials', {
      value: {
        get: jest
          .fn()
          .mockRejectedValue(new DOMException('x', 'NotAllowedError')),
        create: jest.fn()
      },
      configurable: true
    });
    const panel = await panelWith(
      fakeApi({
        status: jest
          .fn()
          .mockResolvedValue(status({ unlocked: false, remaining: null }))
      })
    );
    button(panel, 'Unlock with passkey').click();
    await flush();
    await flush();
    expect(mockWarning).toHaveBeenCalledTimes(1);
    expect(mockError).not.toHaveBeenCalled();
    expect(lines(panel)).toEqual([]);
  });

  it('unlocks with the recovery passphrase', async () => {
    mockAskSecret.mockResolvedValue({
      accepted: true,
      value: 'recovery words'
    });
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValue(status({ unlocked: false, remaining: null }))
    });
    const panel = await panelWith(api);
    button(panel, 'Use recovery passphrase').click();
    await flush();
    expect(mockAskSecret.mock.calls[0][1]).toBe(1);
    expect(api.unlockRecovery).toHaveBeenCalledWith('recovery words', null);
  });

  it('reports a refusal as a red notification with no timeout, and no line in any view', async () => {
    mockAskSecret.mockResolvedValue({ accepted: true, value: 'wrong words' });
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValue(status({ unlocked: false, remaining: null })),
      unlockRecovery: jest
        .fn()
        .mockRejectedValue(new VaultError(403, 'wrong recovery passphrase'))
    });
    const panel = await panelWith(api);
    button(panel, 'Use recovery passphrase').click();
    await flush();
    await flush();
    expect(toasts()).toEqual([['error', 'Wrong recovery passphrase.']]);
    expect(lines(panel)).toEqual([]);
    // A second refusal replaces the first notification: the next action dismisses it.
    button(panel, 'Use recovery passphrase').click();
    await flush();
    await flush();
    expect(mockError).toHaveBeenCalledTimes(2);
    expect(toasts()).toEqual([['error', 'Wrong recovery passphrase.']]);
    // The cog view and Refresh show no line either: the notification is not in the panel.
    (
      panel.node.querySelector(
        'button[title="Vault settings and security"]'
      ) as HTMLElement
    ).click();
    await panel.refresh();
    expect(lines(panel)).toEqual([]);
    expect(text(panel).toLowerCase()).not.toContain(
      'wrong recovery passphrase'
    );
    expect(toasts()).toEqual([['error', 'Wrong recovery passphrase.']]);
  });

  it('shows state, time left and the holder in the status line', async () => {
    const panel = await panelWith(fakeApi());
    const line = panel.node.querySelector('.jp-PasskeyVaultPanel-status')!;
    expect(line.textContent).toContain('Unlocked, 4h 0m left');
    expect(line.textContent).toContain('gpg-agent');
    expect(
      line.querySelector('.jp-PasskeyVaultPanel-diode')!.classList
    ).toContain('jp-mod-active');
  });

  it('keeps the status row gutter in one place in every view', async () => {
    const panel = await panelWith(fakeApi());
    const width = (node: HTMLElement, offset: number, client: number) => {
      Object.defineProperty(node, 'offsetWidth', {
        value: offset,
        configurable: true
      });
      Object.defineProperty(node, 'clientWidth', {
        value: client,
        configurable: true
      });
    };
    const probe = panel.node.querySelector(
      '.jp-PasskeyVaultPanel-gutterProbe'
    ) as HTMLElement;
    const viewport = panel.node.querySelector(
      '.jp-PasskeyVaultPanel-viewport'
    ) as HTMLElement;
    // The probe always shows a classic scrollbar: 17px.
    width(probe, 447, 430);
    // The open category scrolls: its own scrollbar is not the one the row takes.
    width(viewport, 447, 430);
    MessageLoop.sendMessage(panel, Widget.ResizeMessage.UnknownSize);
    expect(panel.node.style.getPropertyValue('--jp-passkey-vault-gutter')).toBe(
      '17px'
    );
    // A category that does not scroll takes the same width.
    width(viewport, 447, 447);
    MessageLoop.sendMessage(panel, Widget.ResizeMessage.UnknownSize);
    expect(panel.node.style.getPropertyValue('--jp-passkey-vault-gutter')).toBe(
      '17px'
    );
    // The settings view takes it too: the body's scrollbar is not the row's.
    (
      panel.node.querySelector(
        'button[title="Vault settings and security"]'
      ) as HTMLElement
    ).click();
    MessageLoop.sendMessage(panel, Widget.ResizeMessage.UnknownSize);
    expect(panel.node.style.getPropertyValue('--jp-passkey-vault-gutter')).toBe(
      '17px'
    );
    // An overlay scrollbar takes no width.
    width(probe, 447, 447);
    MessageLoop.sendMessage(panel, Widget.ResizeMessage.UnknownSize);
    expect(panel.node.style.getPropertyValue('--jp-passkey-vault-gutter')).toBe(
      '0px'
    );
  });

  it("says when the extension's own code holds the key, and why, in the banner and the Key holder tooltip", async () => {
    const s = status();
    s.holder = {
      ...s.holder,
      name: 'memory/memfd_secret',
      about: "this extension's own code, in the server's memory",
      notice:
        'gpg-agent unavailable (not found); install GnuPG (apt install gnupg)'
    };
    const panel = await panelWith(
      fakeApi({ status: jest.fn().mockResolvedValue(s) })
    );
    const line = panel.node.querySelector('.jp-PasskeyVaultPanel-notice')!;
    expect(line.textContent).toBe(
      'gpg-agent unavailable (not found); install GnuPG (apt install gnupg)'
    );
    (
      panel.node.querySelector(
        'button[title="Vault settings and security"]'
      ) as HTMLElement
    ).click();
    const holder = panel.node.querySelector(
      '.jp-PasskeyVaultPanel-pair'
    ) as HTMLElement;
    expect(holder.textContent).toBe('Key holdermemory');
    expect(holder.title).toBe(
      "memory/memfd_secret - this extension's own code, in the server's memory. gpg-agent unavailable (not found); install GnuPG (apt install gnupg)"
    );
  });

  it('replaces the banner notice when a restart changes its reason', async () => {
    const s = status();
    s.holder = {
      ...s.holder,
      name: 'memory/memfd_secret',
      notice:
        'gpg-agent unavailable (not found); install GnuPG (apt install gnupg)'
    };
    const read = jest.fn().mockResolvedValue(s);
    const panel = await panelWith(fakeApi({ status: read }));
    read.mockResolvedValue({
      ...s,
      holder: {
        ...s.holder,
        notice: 'gpg-agent unavailable (it did not start)'
      }
    });
    await panel.refresh();
    expect(
      panel.node.querySelector('.jp-PasskeyVaultPanel-notice')!.textContent
    ).toBe('gpg-agent unavailable (it did not start)');
  });

  it('groups entries by category and filters them as the user types', async () => {
    const panel = await panelWith(fakeApi());
    // The first category with entries opens; the other stays as its band.
    expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
      'true',
      'false'
    ]);
    const headers = Array.from(
      panel.node.querySelectorAll('.jp-PasskeyVaultPanel-sectionLabel')
    ).map(h => h.textContent);
    expect(headers).toEqual(['home (1)', 'infra (2)']);
    // The filter field is hidden until the header's filter button is pressed, and
    // takes the typing at once.
    const toggle = panel.node.querySelector(
      'button[title="Filter entries"]'
    ) as HTMLButtonElement;
    expect(panel.node.querySelector('input')).toBeNull();
    expect(toggle.getAttribute('aria-pressed')).toBe('false');
    const filter = openFilter(panel);
    expect(document.activeElement).toBe(filter);
    expect(filter.placeholder).toBe('Filter entries...');
    expect(toggle.getAttribute('aria-pressed')).toBe('true');
    expect(toggle.classList.contains('jp-mod-active')).toBe(true);
    filter.value = 'gitlab';
    filter.dispatchEvent(new Event('input'));
    const names = Array.from(
      panel.node.querySelectorAll('.jp-PasskeyVaultPanel-rowName')
    ).map(n => n.textContent);
    expect(names).toEqual(['gitlab/api']);
    // The open category has no match, so the category with matches opens in its place.
    expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
      'true'
    ]);
    // Hiding the field clears the filter: no filter the user cannot see narrows the rows.
    toggle.click();
    expect(panel.node.querySelector('input')).toBeNull();
    expect(toggle.getAttribute('aria-pressed')).toBe('false');
    expect(
      panel.node.querySelectorAll('.jp-PasskeyVaultPanel-rowName')
    ).toHaveLength(3);
    // The category that stayed open keeps its place after the filter is gone.
    expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
      'false',
      'true'
    ]);
    expect(openFilter(panel).value).toBe('');
    // The button belongs to the entry list: out of the list it stays in place, disabled.
    (
      panel.node.querySelector(
        'button[title="Vault settings and security"]'
      ) as HTMLElement
    ).click();
    expect(toggle.disabled).toBe(true);
    expect(toggle.style.visibility).toBe('');
  });

  it('shows each entry as its name, username and last-used age, with no buttons', async () => {
    const panel = await panelWith(fakeApi());
    const rows = Array.from(
      panel.node.querySelectorAll('.jp-PasskeyVaultPanel-rowLine')
    );
    expect(rows.map(r => r.textContent)).toEqual([
      'nas/ugoskonradnever',
      'github/apimenever',
      'gitlab/apikjnever'
    ]);
    expect(rows.every(r => r.tagName === 'BUTTON')).toBe(true);
    expect(rows.every(r => r.querySelector('button') === null)).toBe(true);
    // The panel offers no Copy or Show.
    const labels = Array.from(panel.node.querySelectorAll('button')).map(
      b => b.textContent
    );
    expect(labels.filter(l => /Copy|Show/.test(l ?? ''))).toEqual([]);
  });

  it('shows how long ago each entry was used in three grades: now bright, over a week or never dim, the rest plain', async () => {
    const ago = (ms: number): string => new Date(Date.now() - ms).toISOString();
    const entries = [
      { ...ENTRIES[0], name: 'recent', used: ago(30_000) },
      { ...ENTRIES[1], name: 'minutes', used: ago(5 * 60_000) },
      { ...ENTRIES[2], name: 'stale', used: ago(8 * 86_400_000) },
      { ...ENTRIES[0], name: 'unused', used: '' }
    ];
    const panel = await panelWith(
      fakeApi({ entries: jest.fn().mockResolvedValue(entries) })
    );
    const row = (name: string): HTMLElement =>
      Array.from(
        panel.node.querySelectorAll<HTMLElement>(
          '.jp-PasskeyVaultPanel-rowLine'
        )
      ).find(r => r.dataset.focusKey === `row:${name}`) as HTMLElement;
    expect(text(panel)).toContain('now');
    expect(text(panel)).toContain('5m ago');
    expect(text(panel)).toContain('8d ago');
    expect(text(panel)).toContain('never');
    expect(row('recent').classList.contains('jp-mod-recentlyActive')).toBe(
      true
    );
    expect(row('recent').classList.contains('jp-mod-stale')).toBe(false);
    expect(row('minutes').classList.contains('jp-mod-recentlyActive')).toBe(
      false
    );
    expect(row('minutes').classList.contains('jp-mod-stale')).toBe(false);
    expect(row('stale').classList.contains('jp-mod-stale')).toBe(true);
    expect(row('stale').classList.contains('jp-mod-recentlyActive')).toBe(
      false
    );
    expect(row('unused').classList.contains('jp-mod-stale')).toBe(true);
    expect(row('unused').classList.contains('jp-mod-recentlyActive')).toBe(
      false
    );
  });

  it('keeps the not-confirmed notification when the server returns with the vault locked by its restart, whichever read comes first', async () => {
    for (const first of ['tick', 'refresh']) {
      const gone = new NoAnswer();
      const api = fakeApi({ lock: jest.fn().mockRejectedValue(gone) });
      const panel = await panelWith(api);
      api.status.mockRejectedValue(gone);
      lockVault(panel);
      await flush();
      await flush();
      api.status.mockResolvedValue(
        status({ unlocked: false, remaining: null })
      );
      if (first === 'tick') {
        await (panel as any)._tick();
      } else {
        await panel.refresh();
      }
      expect(lines(panel)).toEqual([]);
      expect(toasts()).toEqual([['error', NOT_CONFIRMED]]);
      expect(text(panel)).toContain('Locked');
      panel.dispose();
      clearToasts();
    }
  });

  it('goes on to the choice of a method when a read shows the vault that a lost Create answer wrote', async () => {
    Object.defineProperty(navigator, 'credentials', {
      value: {
        create: jest
          .fn()
          .mockResolvedValue({ rawId: new Uint8Array([9]).buffer }),
        get: jest.fn().mockResolvedValue({
          rawId: new Uint8Array([9]).buffer,
          getClientExtensionResults: () => ({
            prf: { results: { first: new Uint8Array([1]).buffer } }
          })
        })
      },
      configurable: true
    });
    answerDialogs({
      'Add unlock method': ['passkey'],
      'Name the new passkey': true,
      'Confirm the new passkey': true
    });
    mockAskSecret.mockResolvedValue({
      accepted: true,
      value: 'recovery words'
    });
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValueOnce(
          status({
            initialized: false,
            unlocked: false,
            remaining: null,
            slots: []
          })
        )
        .mockResolvedValue(status({ slots: [{ type: 'recovery' }] })),
      init: jest.fn().mockRejectedValue(new NoAnswer())
    });
    const panel = await panelWith(api);
    button(panel, 'Create vault').click();
    await flush();
    await flush();
    await flush();
    expect(api.addPasskey).toHaveBeenCalled();
    expect(lines(panel)).toEqual([]);
    expect(successes()).toEqual(['Vault created']);
    mockAskSecret.mockReset();
  });

  it('says a Create whose answer was lost is not confirmed while the server cannot be read, with no advice to create again', async () => {
    mockAskSecret.mockResolvedValue({
      accepted: true,
      value: 'recovery words'
    });
    const api = fakeApi({
      status: jest.fn().mockResolvedValueOnce(
        status({
          initialized: false,
          unlocked: false,
          remaining: null,
          slots: []
        })
      ),
      init: jest.fn().mockRejectedValue(new NoAnswer())
    });
    const panel = await panelWith(api);
    api.status.mockRejectedValue(new NoAnswer());
    button(panel, 'Create vault').click();
    await flush();
    await flush();
    expect(api.addPasskey).not.toHaveBeenCalled();
    const notDone = ['error', CREATE_NOT_CONFIRMED];
    expect(lines(panel)).toEqual([LOST]);
    expect(toasts()).toEqual([notDone]);
    // The server answers with the vault: its state shows the Create landed. A change
    // read from the server dismisses no notification: the user does, or the next action.
    api.status.mockResolvedValue(status({ slots: [{ type: 'recovery' }] }));
    await (panel as any)._tick();
    expect(lines(panel)).toEqual([]);
    expect(toasts()).toEqual([notDone]);
    mockAskSecret.mockReset();
  });

  it('offers Create again when the read after a lost answer shows no vault', async () => {
    const create = jest.fn();
    Object.defineProperty(navigator, 'credentials', {
      value: { create, get: jest.fn() },
      configurable: true
    });
    mockAskSecret.mockResolvedValue({
      accepted: true,
      value: 'recovery words'
    });
    const none = status({
      initialized: false,
      unlocked: false,
      remaining: null,
      slots: []
    });
    const api = fakeApi({
      status: jest.fn().mockResolvedValue(none),
      init: jest.fn().mockRejectedValue(new NoAnswer())
    });
    const panel = await panelWith(api);
    button(panel, 'Create vault').click();
    await flush();
    await flush();
    expect(create).not.toHaveBeenCalled();
    expect(lines(panel)).toEqual([]);
    expect(toasts()).toEqual([['error', CREATE_NOT_CONFIRMED]]);
    expect(button(panel, 'Create vault')).toBeTruthy();
    mockAskSecret.mockReset();
  });

  it('reads nothing more when Create is refused with an answer', async () => {
    // A vault made from the CLI meanwhile: the refusal is an answer, not a lost one.
    const create = jest.fn();
    Object.defineProperty(navigator, 'credentials', {
      value: { create, get: jest.fn() },
      configurable: true
    });
    mockAskSecret.mockResolvedValue({
      accepted: true,
      value: 'recovery words'
    });
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValueOnce(
          status({
            initialized: false,
            unlocked: false,
            remaining: null,
            slots: []
          })
        )
        .mockResolvedValue(status({ unlocked: false, remaining: null })),
      init: jest
        .fn()
        .mockRejectedValue(
          new VaultError(400, 'a vault already exists at ~/vault.json')
        )
    });
    const panel = await panelWith(api);
    button(panel, 'Create vault').click();
    await flush();
    await flush();
    expect(create).not.toHaveBeenCalled();
    expect(lines(panel)).toEqual([]);
    expect(toasts()).toEqual([
      ['error', 'A vault already exists at ~/vault.json.']
    ]);
    mockAskSecret.mockReset();
  });

  it('reads at once when the browser tab is shown again', async () => {
    const api = fakeApi();
    const panel = await panelWith(api);
    MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
    await flush();
    Object.defineProperty(document, 'hidden', {
      value: true,
      configurable: true
    });
    // Locked from the CLI while the tab was hidden.
    api.status.mockResolvedValue(status({ unlocked: false, remaining: null }));
    document.dispatchEvent(new Event('visibilitychange'));
    await flush();
    expect(text(panel)).toContain('Unlocked');
    Object.defineProperty(document, 'hidden', {
      value: false,
      configurable: true
    });
    document.dispatchEvent(new Event('visibilitychange'));
    await flush();
    await flush();
    expect(text(panel)).toContain('Locked');
    expect(text(panel)).not.toContain('Unlocked');
    // A hidden panel stops listening.
    MessageLoop.sendMessage(panel, Widget.Msg.BeforeHide);
    const reads = api.status.mock.calls.length;
    document.dispatchEvent(new Event('visibilitychange'));
    await flush();
    expect(api.status.mock.calls.length).toBe(reads);
    panel.dispose();
  });

  it('stops reading when it is moved to the other sidebar', async () => {
    // The sidebar detaches the panel before hiding it, so no hide message comes.
    const api = fakeApi();
    const panel = await panelWith(api);
    MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
    await flush();
    MessageLoop.sendMessage(panel, Widget.Msg.BeforeDetach);
    expect((panel as any)._timer).toBeNull();
    const reads = api.status.mock.calls.length;
    document.dispatchEvent(new Event('visibilitychange'));
    await flush();
    expect(api.status.mock.calls.length).toBe(reads);
    panel.dispose();
  });

  it('reads nothing while the browser tab is hidden', async () => {
    const api = fakeApi();
    const panel = await panelWith(api);
    const reads = api.status.mock.calls.length;
    Object.defineProperty(document, 'hidden', {
      value: true,
      configurable: true
    });
    try {
      await (panel as any)._tick();
      expect(api.status.mock.calls.length).toBe(reads);
    } finally {
      Object.defineProperty(document, 'hidden', {
        value: false,
        configurable: true
      });
    }
    await (panel as any)._tick();
    expect(api.status.mock.calls.length).toBe(reads + 1);
  });

  it('clears the filter after a saved Edit, so the edited entry shows', async () => {
    mockViewEntry.mockResolvedValue('edit');
    mockEditEntry.mockResolvedValue({ name: 'nas/ugos', username: 'k2' });
    const api = fakeApi();
    const panel = await panelWith(api);
    const filter = openFilter(panel);
    filter.value = 'konrad';
    filter.dispatchEvent(new Event('input'));
    api.entries.mockResolvedValue([
      ENTRIES[0],
      ENTRIES[1],
      { ...ENTRIES[2], username: 'k2' }
    ]);
    (
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
    ).click();
    await flush();
    await flush();
    expect(api.edit).toHaveBeenCalledWith('nas/ugos', { username: 'k2' });
    expect(filter.value).toBe('');
    expect(text(panel)).toContain('nas/ugos');
  });

  it('clears the filter after Add, so the new entry shows', async () => {
    mockEditEntry.mockResolvedValue({ name: 'new/one', username: 'x' });
    const api = fakeApi();
    const panel = await panelWith(api);
    const filter = openFilter(panel);
    filter.value = 'github';
    filter.dispatchEvent(new Event('input'));
    api.entries.mockResolvedValue([
      ...ENTRIES,
      { ...ENTRIES[0], name: 'new/one', username: 'x', url: 'https://x.org' }
    ]);
    (
      panel.node.querySelector('button[title="Add an entry"]') as HTMLElement
    ).click();
    await flush();
    await flush();
    expect(api.add).toHaveBeenCalledWith('new/one', { username: 'x' });
    expect(filter.value).toBe('');
    expect(text(panel)).toContain('new/one');
  });

  it('opens no form for an entry deleted elsewhere while its popup was open', async () => {
    mockViewEntry.mockImplementation(async () => {
      api.entries.mockResolvedValue([ENTRIES[0], ENTRIES[1]]);
      await panel.refresh();
      return 'edit';
    });
    const api = fakeApi();
    const panel = await panelWith(api);
    (
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
    ).click();
    await flush();
    await flush();
    expect(mockEditEntry).not.toHaveBeenCalled();
    expect(lines(panel)).toEqual([]);
    expect(toasts()).toEqual([['warn', 'nas/ugos was deleted.']]);
  });

  it('shows one failure notification at a time: a refusal outside an action replaces the last one', async () => {
    mockConfirmDelete.mockResolvedValue(true);
    const api = fakeApi({
      remove: jest
        .fn()
        .mockRejectedValue(new VaultError(500, 'vault remove failed: OSError'))
    });
    const panel = await panelWith(api);
    const row = () =>
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement;
    mockViewEntry.mockResolvedValueOnce('delete');
    row().click();
    await flush();
    await flush();
    expect(toasts()).toEqual([['error', 'Vault remove failed: OSError.']]);
    // Deleted from the CLI while its popup was open again: no action runs, and the
    // guard's notification takes the place of the last one.
    mockViewEntry.mockImplementationOnce(async () => {
      api.entries.mockResolvedValue([ENTRIES[0], ENTRIES[1]]);
      await panel.refresh();
      return 'edit';
    });
    row().click();
    await flush();
    await flush();
    expect(mockEditEntry).not.toHaveBeenCalled();
    expect(toasts()).toEqual([['warn', 'nas/ugos was deleted.']]);
  });

  it('opens Edit when the entries could not be read, not calling the entry deleted', async () => {
    mockViewEntry.mockImplementation(async () => {
      api.entries.mockRejectedValueOnce(new NoAnswer());
      await panel.refresh();
      return 'edit';
    });
    const api = fakeApi();
    const panel = await panelWith(api);
    (
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
    ).click();
    await flush();
    await flush();
    expect(mockEditEntry.mock.calls[0][1]).toEqual(ENTRIES[2]);
    expect(text(panel)).not.toContain('deleted elsewhere');
  });

  it('names the entry whose change it could not confirm', async () => {
    mockViewEntry.mockResolvedValue('edit');
    mockEditEntry.mockResolvedValue({ name: 'nas/ugos', password: 'new' });
    const gone = new NoAnswer();
    const api = fakeApi({ edit: jest.fn().mockRejectedValue(gone) });
    const panel = await panelWith(api);
    api.status.mockRejectedValue(gone);
    (
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
    ).click();
    await flush();
    await flush();
    expect(lines(panel)).toEqual([LOST]);
    expect(toasts()).toEqual([
      [
        'error',
        'Change to nas/ugos not confirmed - retry when the server answers.'
      ]
    ]);
  });

  it('leaves the list alone when an action starts while a tick re-reads a change', async () => {
    const api = fakeApi();
    const panel = await panelWith(api);
    const row = panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine');
    let answer: (s: any) => void = () => undefined;
    api.status
      .mockResolvedValueOnce(status({ revision: 'changed-by-an-agent' }))
      .mockReturnValueOnce(new Promise(r => (answer = r)));
    const reading = (panel as any)._tick();
    await flush();
    (panel as any)._busy = true;
    answer(status({ revision: 'changed-by-an-agent' }));
    await reading;
    expect(panel.node.contains(row)).toBe(true);
  });

  it('leaves the list alone when an action starts while a tick is reading', async () => {
    const api = fakeApi();
    const panel = await panelWith(api);
    const row = panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine');
    let answer: (s: any) => void = () => undefined;
    api.status.mockReturnValueOnce(new Promise(r => (answer = r)));
    const reading = (panel as any)._tick();
    (panel as any)._busy = true;
    answer(status({ revision: 'changed-by-an-agent' }));
    await reading;
    expect(panel.node.contains(row)).toBe(true);
    expect(api.entries).toHaveBeenCalledTimes(1);
  });

  it('sends nothing when Edit is saved unchanged', async () => {
    mockViewEntry.mockResolvedValue('edit');
    mockEditEntry.mockResolvedValue({ name: 'nas/ugos' });
    const api = fakeApi();
    const panel = await panelWith(api);
    (
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
    ).click();
    await flush();
    await flush();
    expect(mockEditEntry).toHaveBeenCalled();
    expect(api.edit).not.toHaveBeenCalled();
  });

  it('edits the entry as last read and sends the fields the form answers', async () => {
    // The URL changed elsewhere while the popup was open; the form changes the notes.
    const changedUrl = { ...ENTRIES[2], url: 'https://nas.example:5001' };
    mockViewEntry.mockImplementation(async () => {
      api.entries.mockResolvedValue([ENTRIES[0], ENTRIES[1], changedUrl]);
      await panel.refresh();
      return 'edit';
    });
    mockEditEntry.mockResolvedValue({ name: 'nas/ugos', notes: 'rack 2' });
    const api = fakeApi();
    const panel = await panelWith(api);
    (
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
    ).click();
    await flush();
    await flush();
    expect(mockEditEntry.mock.calls[0][1]).toEqual(changedUrl);
    expect(api.edit).toHaveBeenCalledWith('nas/ugos', { notes: 'rack 2' });
  });

  it('opens the entry in its popup, and Edit there opens Edit entry for it', async () => {
    mockViewEntry.mockResolvedValue('edit');
    mockEditEntry.mockResolvedValue({ name: 'nas/ugos', username: 'k2' });
    const api = fakeApi();
    const panel = await panelWith(api);
    (
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
    ).click(); // Enter and Space on a button fire click
    await flush();
    await flush();
    expect(mockViewEntry).toHaveBeenCalledWith(ENTRIES[2], {
      proven: expect.any(Function),
      passkey: expect.any(Function),
      reveal: expect.any(Function),
      typed: ['passphrase']
    });
    // The names of the other entries are taken: the name field renames.
    expect(mockEditEntry).toHaveBeenCalledWith(
      expect.any(Function),
      ENTRIES[2],
      ['github/api', 'gitlab/api'],
      ['infra', 'home'],
      undefined
    );
    expect(api.edit).toHaveBeenCalledWith('nas/ugos', { username: 'k2' });
  });

  it('puts focus back on the row before Delete asks, when a redraw replaced the list', async () => {
    const api = fakeApi();
    const panel = await panelWith(api);
    // The popup had focus; a read meanwhile replaced every row.
    mockViewEntry.mockImplementation(async () => {
      (document.activeElement as HTMLElement | null)?.blur();
      await panel.refresh();
      return 'delete';
    });
    let focusAtConfirm: string | undefined;
    mockConfirmDelete.mockImplementation(async () => {
      focusAtConfirm = (document.activeElement as HTMLElement).dataset.focusKey;
      return false;
    });
    (
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
    ).click();
    await flush();
    await flush();
    expect(focusAtConfirm).toBe('row:nas/ugos');
  });

  it('marks a mouse-opened row until focus comes from an element or a press lands in the panel', async () => {
    mockViewEntry.mockResolvedValue(null);
    const panel = await panelWith(fakeApi());
    const row = () =>
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement;
    const marked = () => panel.node.classList.contains('jp-mod-mouseOpened');
    const click = (detail: number) =>
      row().dispatchEvent(new MouseEvent('click', { bubbles: true, detail }));
    const focusin = (relatedTarget: EventTarget | null) =>
      row().dispatchEvent(
        new FocusEvent('focusin', { bubbles: true, relatedTarget })
      );
    click(1);
    await flush();
    expect(marked()).toBe(true);
    // Enter and Space click with detail 0.
    click(0);
    await flush();
    expect(marked()).toBe(false);
    click(1);
    await flush();
    // A closing popup gives focus back from no element: the mark stays.
    focusin(null);
    expect(marked()).toBe(true);
    focusin(document.body);
    expect(marked()).toBe(false);
    click(1);
    await flush();
    // A press on a point of the panel that is not a row.
    (
      panel.node.querySelector('.jp-PasskeyVaultPanel-list') as HTMLElement
    ).dispatchEvent(new Event('pointerdown', { bubbles: true }));
    expect(marked()).toBe(false);
  });

  it('opens no form when the unlock ran out behind the popup, before the next read', async () => {
    // 10 s left at the first read; the server says locked from then on.
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValueOnce(status({ remaining: 10 }))
        .mockResolvedValue(status({ unlocked: false, remaining: null }))
    });
    const panel = await panelWith(api);
    const now = jest.spyOn(Date, 'now');
    const start = Date.now();
    mockViewEntry.mockImplementation(async () => {
      // 20 s pass while the popup is open; no status read happens meanwhile.
      now.mockReturnValue(start + 20000);
      return 'edit';
    });
    try {
      (
        panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
      ).click();
      await flush();
      await flush();
      expect(mockEditEntry).not.toHaveBeenCalled();
      expect(toasts()).toEqual([['warn', 'Vault locked - unlock and retry.']]);
      // The locked view, with its unlock, not the list under a stale status line.
      expect(
        panel.node.querySelector('.jp-PasskeyVaultPanel-stateText')?.textContent
      ).toBe('Locked');
      expect(button(panel, 'Unlock with passkey')).toBeTruthy();
    } finally {
      now.mockRestore();
    }
  });

  it('opens no Add form when the unlock ran out before the next read', async () => {
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValueOnce(status({ remaining: 10 }))
        .mockResolvedValue(status({ unlocked: false, remaining: null }))
    });
    const panel = await panelWith(api);
    const now = jest.spyOn(Date, 'now').mockReturnValue(Date.now() + 20000);
    try {
      (
        panel.node.querySelector('button[title="Add an entry"]') as HTMLElement
      ).click();
      await flush();
      await flush();
      expect(mockEditEntry).not.toHaveBeenCalled();
      expect(toasts()).toEqual([['warn', 'Vault locked - unlock and retry.']]);
      expect(lines(panel)).toEqual([]);
      expect(button(panel, 'Unlock with passkey')).toBeTruthy();
    } finally {
      now.mockRestore();
    }
  });

  it('keeps the lock notification when a read finds the vault unlocked elsewhere, and the next action dismisses it', async () => {
    // 10 s left, then locked, then unlocked again from the CLI.
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValueOnce(status({ remaining: 10 }))
        .mockResolvedValueOnce(status({ unlocked: false, remaining: null }))
        .mockResolvedValue(status())
    });
    const panel = await panelWith(api);
    const now = jest.spyOn(Date, 'now').mockReturnValue(Date.now() + 20000);
    try {
      (
        panel.node.querySelector('button[title="Add an entry"]') as HTMLElement
      ).click();
      await flush();
      const locked = ['warn', 'Vault locked - unlock and retry.'];
      expect(toasts()).toEqual([locked]);
      // `vault unlock` from the CLI; the notification's click reads again.
      await panel.refresh();
      expect(text(panel)).toContain('nas/ugos');
      expect(toasts()).toEqual([locked]);
      (
        panel.node.querySelector('button[title="Add an entry"]') as HTMLElement
      ).click();
      await flush();
      expect(mockEditEntry).toHaveBeenCalledTimes(1);
      expect(toasts()).toEqual([]);
    } finally {
      now.mockRestore();
    }
  });

  it('drops a failed read after the lock notification, once the vault is unlocked elsewhere', async () => {
    // The 15 s read first in one run, Refresh first in the other: each drop rule.
    for (const next of ['tick', 'refresh']) {
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValueOnce(status({ remaining: 10 }))
          .mockResolvedValueOnce(status({ unlocked: false, remaining: null }))
          .mockRejectedValueOnce(new NoAnswer())
          .mockResolvedValue(status())
      });
      const panel = await panelWith(api);
      const now = jest.spyOn(Date, 'now').mockReturnValue(Date.now() + 20000);
      try {
        (
          panel.node.querySelector(
            'button[title="Add an entry"]'
          ) as HTMLElement
        ).click();
        await flush();
        expect(toasts()).toEqual([
          ['warn', 'Vault locked - unlock and retry.']
        ]);
        // A Refresh while the server restarts, then `vault unlock` from the CLI.
        await panel.refresh();
        expect(lines(panel)).toEqual([LOST]);
        await (next === 'tick' ? (panel as any)._tick() : panel.refresh());
        expect(lines(panel)).toEqual([]);
        expect(text(panel)).toContain('nas/ugos');
      } finally {
        now.mockRestore();
        panel.dispose();
        clearToasts();
      }
    }
  });

  it('a refresh keeps every scroll position and the focused row', async () => {
    const api = fakeApi({
      entries: jest.fn().mockResolvedValue(threeCategories())
    });
    const panel = await panelWith(api);
    harmonica(panel, 222);
    rows(panel, 500);
    // A first render has nothing to keep: every section starts at its top.
    expect(viewports(panel).every(v => v.scrollTop === 0)).toBe(true);
    const home = viewports(panel)[0];
    const row = home.querySelector(
      '.jp-PasskeyVaultPanel-rowLine'
    ) as HTMLElement;
    row.focus();
    home.scrollTop = 120;
    const body = panel.node.querySelector(
      '.jp-PasskeyVaultPanel-body'
    ) as HTMLElement;
    body.scrollTop = 40;
    const list = panel.node.querySelector(
      '.jp-PasskeyVaultPanel-list'
    ) as HTMLElement;
    list.scrollTop = 60;
    // The poll reads a changed revision: the list is redrawn.
    api.status.mockResolvedValue(status({ revision: 'next' }));
    api.entries.mockResolvedValue([
      ...threeCategories(),
      { ...ENTRIES[0], name: 'home/two', category: 'home' }
    ]);
    await panel.poll();
    // New viewports: the redraw happened, and every position and the focus came back.
    expect(viewports(panel)[0]).not.toBe(home);
    rows(panel, 500);
    expect(viewports(panel)[0].scrollTop).toBe(120);
    expect(
      (panel.node.querySelector('.jp-PasskeyVaultPanel-body') as HTMLElement)
        .scrollTop
    ).toBe(40);
    expect(
      (panel.node.querySelector('.jp-PasskeyVaultPanel-list') as HTMLElement)
        .scrollTop
    ).toBe(60);
    expect(document.activeElement).toBe(
      panel.node.querySelector('[data-focus-key="row:home/one"]')
    );
    expect(text(panel)).toContain('home/two');
  });

  it('keeps focus in the panel when a refresh folds the focused row behind another category', async () => {
    const api = fakeApi({
      entries: jest.fn().mockResolvedValue([
        { ...ENTRIES[0], name: 'delaval/one', category: 'Delaval' },
        { ...ENTRIES[1], name: 'other/one', category: 'Other' }
      ])
    });
    const panel = await panelWith(api);
    harmonica(panel, 222);
    rows(panel, 500);
    const row = panel.node.querySelector(
      '[data-focus-key="row:delaval/one"]'
    ) as HTMLElement;
    row.focus();
    // The category rename folds Delaval behind Other: the row survives, inert.
    api.status.mockResolvedValue(status({ revision: 'next' }));
    api.entries.mockResolvedValue([
      { ...ENTRIES[0], name: 'delaval/one', category: 'Work/Delaval' },
      { ...ENTRIES[1], name: 'other/one', category: 'Other' }
    ]);
    await panel.poll();
    const folded = panel.node.querySelector(
      '[data-focus-key="row:delaval/one"]'
    ) as HTMLElement;
    expect(folded).not.toBeNull();
    expect(folded.closest('[inert]')).not.toBeNull();
    // jsdom focuses an inert row, so only the guard keeps focus in the panel.
    expect(document.activeElement).toBe(
      panel.node.querySelector('button[title="Refresh"]')
    );
  });

  it('a poll whose only change is the countdown redraws nothing', async () => {
    const api = fakeApi({
      entries: jest.fn().mockResolvedValue(threeCategories()),
      status: jest
        .fn()
        .mockResolvedValueOnce(status({ remaining: 100 }))
        .mockResolvedValue(status({ remaining: 90 }))
    });
    const panel = await panelWith(api);
    harmonica(panel, 222);
    rows(panel, 500);
    const home = viewports(panel)[0];
    const row = home.querySelector(
      '.jp-PasskeyVaultPanel-rowLine'
    ) as HTMLElement;
    row.focus();
    home.scrollTop = 120;
    await panel.poll();
    // The countdown is not part of the shape a redraw depends on: same nodes.
    expect(viewports(panel)[0]).toBe(home);
    expect(home.scrollTop).toBe(120);
    expect(document.activeElement).toBe(row);
    expect(api.entries).toHaveBeenCalledTimes(1);
  });

  it('lands a refresh during a glide without stopping it, then redraws where the rows rest', async () => {
    jest.useFakeTimers();
    try {
      const api = fakeApi({
        entries: jest.fn().mockResolvedValue(threeCategories())
      });
      const panel = await panelWith(api);
      harmonica(panel, 222);
      rows(panel, 4000);
      // A fast flick: the panel glides the open rows after the let-go event.
      await wheels(panel, [40, 30, 20, 0, 10]);
      const home = viewports(panel)[0];
      expect(home.scrollTop).toBe(90);
      // A change read now waits: a redraw would replace the viewports under the glide.
      api.status.mockResolvedValue(status({ revision: 'next' }));
      api.entries.mockResolvedValue([
        ...threeCategories(),
        { ...ENTRIES[0], name: 'home/two', category: 'home' }
      ]);
      await panel.refresh();
      const gliding = home.scrollTop;
      await jest.advanceTimersByTimeAsync(16);
      // The same viewport still owns the rows, and the glide moved on.
      expect(viewports(panel)[0]).toBe(home);
      expect(home.scrollTop).toBeGreaterThan(gliding);
      // No let-go event comes: the coast stop ends the glide, and the held-back
      // redraw runs with the rows where they came to rest.
      await jest.advanceTimersByTimeAsync(200);
      const rested = home.scrollTop;
      expect(viewports(panel)[0]).not.toBe(home);
      rows(panel, 4000);
      expect(text(panel)).toContain('home/two');
      expect(viewports(panel)[0].scrollTop).toBe(rested);
    } finally {
      jest.useRealTimers();
    }
  });

  it('lands a refresh between the events of a swipe without ending its glide', async () => {
    jest.useFakeTimers();
    try {
      const api = fakeApi({
        entries: jest.fn().mockResolvedValue(threeCategories())
      });
      const panel = await panelWith(api);
      harmonica(panel, 222);
      rows(panel, 4000);
      // Two falling events: the swipe is on, and nothing animates between them.
      await wheels(panel, [40, 30]);
      expect(viewports(panel)[0].scrollTop).toBe(70);
      api.status.mockResolvedValue(status({ revision: 'next' }));
      await panel.refresh();
      const home = viewports(panel)[0];
      rows(panel, 4000);
      // The rows were redrawn where the swipe left them.
      expect(home.scrollTop).toBe(70);
      // The rest of the same swipe scrolls and the lift starts its glide: the redraw
      // ended neither the swipe nor its coast-out.
      await wheels(panel, [20, 0, 10]);
      expect(home.scrollTop).toBe(90);
      await jest.advanceTimersByTimeAsync(16);
      expect(viewports(panel)[0]).toBe(home);
      expect(home.scrollTop).toBeGreaterThan(90);
      await jest.advanceTimersByTimeAsync(200);
    } finally {
      jest.useRealTimers();
    }
  });

  it('opens no form when the vault locked while the popup was open', async () => {
    const api = fakeApi();
    const panel = await panelWith(api);
    // The unlock runs out behind the popup; Edit is chosen after that.
    mockViewEntry.mockImplementation(async () => {
      api.status.mockResolvedValue(
        status({ unlocked: false, remaining: null })
      );
      await panel.refresh();
      return 'edit';
    });
    (
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
    ).click();
    await flush();
    await flush();
    expect(mockEditEntry).not.toHaveBeenCalled();
    expect(lines(panel)).toEqual([]);
    expect(toasts()).toEqual([['warn', 'Vault locked - unlock and retry.']]);
  });

  it("reveals through a passkey request, sending the server that request's PRF", async () => {
    mockViewEntry.mockResolvedValue(null);
    fakePasskey();
    const api = fakeApi();
    const panel = await panelWith(api);
    (
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
    ).click();
    await flush();
    const how = mockViewEntry.mock.calls[0][1];
    expect(api.revealPassword).not.toHaveBeenCalled();
    const proof = await how.passkey();
    expect(proof).toEqual({ cred_id: 'AAEC', prf: 'CQkJ' });
    expect(await how.reveal(proof)).toBe('s3cret-value');
    expect(api.revealPassword).toHaveBeenCalledWith('nas/ugos', proof);
    // No authenticator app and no unlock password in this vault.
    expect(how.typed).toEqual(['passphrase']);
    expect(text(panel)).not.toContain('s3cret-value');
  });

  it('re-reads the entries as soon as a reveal returns', async () => {
    mockViewEntry.mockResolvedValue(null);
    const api = fakeApi();
    const panel = await panelWith(api);
    (
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
    ).click();
    await flush();
    const how = mockViewEntry.mock.calls[0][1];
    const reads = api.entries.mock.calls.length;
    const value = await how.reveal();
    await flush();
    expect(value).toBe('s3cret-value');
    expect(api.entries.mock.calls.length).toBe(reads + 1);
  });

  it('tells the popup whether this tab has just unlocked or proven, and reads plainly then', async () => {
    mockViewEntry.mockResolvedValue(null);
    const api = fakeApi();
    const panel = await panelWith(api);
    (
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
    ).click();
    await flush();
    const how = mockViewEntry.mock.calls[0][1];
    // Read at each press of the eye: the minute can end while the popup is open.
    expect(how.proven()).toBe(false);
    api.proven = true;
    expect(how.proven()).toBe(true);
    expect(await how.reveal()).toBe('s3cret-value');
    expect(api.revealPassword).toHaveBeenCalledWith('nas/ugos', undefined);
  });

  it('asks before deleting from the popup, and keeps the entry when that is declined', async () => {
    mockViewEntry.mockResolvedValue('delete');
    mockConfirmDelete.mockResolvedValueOnce(false).mockResolvedValue(true);
    const api = fakeApi();
    const panel = await panelWith(api);
    const row = () =>
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement;
    row().click();
    await flush();
    await flush();
    expect(mockConfirmDelete).toHaveBeenCalledWith('nas/ugos');
    expect(api.remove).not.toHaveBeenCalled();
    expect(text(panel)).not.toContain('Deleted');
    row().click();
    await flush();
    await flush();
    expect(api.remove).toHaveBeenCalledWith('nas/ugos');
    // The row goes: no line and no notification report the delete.
    expect(lines(panel)).toEqual([]);
    expect(successes()).toEqual([]);
  });

  it('runs one action at a time', async () => {
    let release: () => void = () => undefined;
    const api = fakeApi({
      lock: jest.fn(() => new Promise<void>(r => (release = () => r())))
    });
    const panel = await panelWith(api);
    lockVault(panel);
    lockVault(panel);
    expect(panel.node.classList).toContain('jp-mod-busy');
    release();
    await flush();
    expect(api.lock).toHaveBeenCalledTimes(1);
    expect(panel.node.classList).not.toContain('jp-mod-busy');
  });

  it('locks at the end of the action that runs when Lock is pressed', async () => {
    let release: (v: undefined) => void = () => undefined;
    mockEditEntry.mockReturnValueOnce(
      new Promise<undefined>(r => (release = r))
    );
    const api = fakeApi({
      lock: jest.fn(async () => {
        api.status.mockResolvedValue(
          status({ unlocked: false, remaining: null })
        );
      })
    });
    const panel = await panelWith(api);
    (
      panel.node.querySelector('button[title="Add an entry"]') as HTMLElement
    ).click();
    await flush();
    expect(panel.node.getAttribute('aria-busy')).toBe('true');
    lockVault(panel);
    // The press is held while the Add action runs, then sent once.
    expect(api.lock).not.toHaveBeenCalled();
    release(undefined);
    await flush();
    await flush();
    await flush();
    expect(api.lock).toHaveBeenCalledTimes(1);
    // The panel read the state after the lock and shows the locked vault.
    expect(text(panel)).toContain('Locked');
    expect(panel.node.getAttribute('aria-busy')).toBeNull();
  });

  it('locks at once when pressed while idle', async () => {
    const api = fakeApi({
      lock: jest.fn(async () => {
        api.status.mockResolvedValue(
          status({ unlocked: false, remaining: null })
        );
      })
    });
    const panel = await panelWith(api);
    lockVault(panel);
    await flush();
    await flush();
    expect(api.lock).toHaveBeenCalledTimes(1);
    expect(text(panel)).toContain('Locked');
  });

  describe('the lock icon asks for a second press (ACC-PANEL-562)', () => {
    beforeEach(() => {
      jest.useFakeTimers();
    });

    afterEach(() => {
      jest.useRealTimers();
    });

    /** The icon and the status row are both armed, or both at rest. */
    function expectArmed(panel: VaultPanel, armed: boolean): void {
      const lock = lockIcon(panel);
      const title = armed ? 'Press again to lock the vault' : 'Lock the vault';
      expect(lock.title).toBe(title);
      expect(lock.getAttribute('aria-label')).toBe(title);
      expect(lock.classList.contains('jp-mod-confirm')).toBe(armed);
      const row = panel.node.querySelector('.jp-PasskeyVaultPanel-status')!;
      if (armed) {
        expect(row.textContent).toBe(title);
      } else {
        expect(row.textContent).toMatch(/^(Unlocked, .* left|Locked)/);
      }
      // Nothing is drawn below the list, where a line would move the bands.
      expect(lines(panel)).toEqual([]);
    }

    it('arms on the first press, sends no request and keeps the focus', async () => {
      const api = fakeApi();
      const panel = await panelWith(api);
      const lock = lockIcon(panel);
      expectArmed(panel, false);
      lock.focus();
      lock.click();
      expectArmed(panel, true);
      // A poll's redraw keeps the arm, the icon and its focus.
      await panel.refresh();
      expectArmed(panel, true);
      expect(lockIcon(panel)).toBe(lock);
      expect(document.activeElement).toBe(lock);
      expect(api.lock).not.toHaveBeenCalled();
      panel.dispose();
    });

    it('locks on a second press 500 ms later', async () => {
      const api = fakeApi();
      const panel = await panelWith(api);
      lockIcon(panel).click();
      await jest.advanceTimersByTimeAsync(ARM_DELAY_MS);
      expect(api.lock).not.toHaveBeenCalled();
      lockIcon(panel).click();
      expect(api.lock).toHaveBeenCalledTimes(1);
      expectArmed(panel, false);
      await jest.advanceTimersByTimeAsync(0);
      panel.dispose();
    });

    it('ignores a press before 500 ms and the repeats of a held Enter', async () => {
      const api = fakeApi();
      const panel = await panelWith(api);
      lockIcon(panel).click();
      await jest.advanceTimersByTimeAsync(ARM_DELAY_MS - 1);
      lockIcon(panel).click();
      expect(api.lock).not.toHaveBeenCalled();
      expectArmed(panel, true);
      // The browser clicks a button at each keydown of Enter that is not prevented.
      const enter = (repeat: boolean) =>
        lockIcon(panel).dispatchEvent(
          new KeyboardEvent('keydown', {
            key: 'Enter',
            repeat,
            cancelable: true
          })
        );
      expect(enter(false)).toBe(true);
      expect(enter(true)).toBe(false);
      panel.dispose();
    });

    it('returns to rest 5 s after the first press, and the next press arms again', async () => {
      const api = fakeApi();
      const panel = await panelWith(api);
      lockIcon(panel).click();
      await jest.advanceTimersByTimeAsync(ARM_LAPSE_MS - 1);
      expectArmed(panel, true);
      await jest.advanceTimersByTimeAsync(1);
      expectArmed(panel, false);
      lockIcon(panel).click();
      expectArmed(panel, true);
      expect(api.lock).not.toHaveBeenCalled();
      panel.dispose();
    });

    it('arms while an action runs, and the second press locks when that action ends', async () => {
      let release: (v: undefined) => void = () => undefined;
      mockEditEntry.mockReturnValueOnce(
        new Promise<undefined>(r => (release = r))
      );
      const api = fakeApi();
      const panel = await panelWith(api);
      (
        panel.node.querySelector('button[title="Add an entry"]') as HTMLElement
      ).click();
      await jest.advanceTimersByTimeAsync(0);
      expect(panel.node.getAttribute('aria-busy')).toBe('true');
      lockIcon(panel).click();
      expectArmed(panel, true);
      await jest.advanceTimersByTimeAsync(ARM_DELAY_MS);
      lockIcon(panel).click();
      expectArmed(panel, false);
      expect(api.lock).not.toHaveBeenCalled();
      release(undefined);
      await jest.advanceTimersByTimeAsync(0);
      expect(api.lock).toHaveBeenCalledTimes(1);
      panel.dispose();
    });

    it('is disarmed by the cog, another action, a hide and a lock by another route', async () => {
      const api = fakeApi();
      const panel = await panelWith(api);
      const press = (title: string) =>
        (
          panel.node.querySelector(`button[title="${title}"]`) as HTMLElement
        ).click();
      lockIcon(panel).click();
      press('Vault settings and security');
      expectArmed(panel, false);
      press('Vault settings and security');
      mockEditEntry.mockResolvedValueOnce(undefined);
      lockIcon(panel).click();
      press('Add an entry');
      await jest.advanceTimersByTimeAsync(0);
      expect(mockEditEntry).toHaveBeenCalled();
      expectArmed(panel, false);
      lockIcon(panel).click();
      MessageLoop.sendMessage(panel, Widget.Msg.BeforeHide);
      expectArmed(panel, false);
      lockIcon(panel).click();
      expectArmed(panel, true);
      api.status.mockResolvedValue(status({ unlocked: false }));
      await panel.refresh();
      expectArmed(panel, false);
      expect(api.lock).not.toHaveBeenCalled();
      panel.dispose();
    });

    it('leaves no lapse running when an armed panel is disposed', async () => {
      const panel = await panelWith(fakeApi());
      const before = jest.getTimerCount();
      lockIcon(panel).click();
      expect(jest.getTimerCount()).toBe(before + 1);
      panel.dispose();
      expect(jest.getTimerCount()).toBe(0);
      expectArmed(panel, false);
    });

    it('is the only armed control, beside a Remove button', async () => {
      const api = fakeApi();
      const panel = await panelWith(api);
      (
        panel.node.querySelector(
          'button[title="Vault settings and security"]'
        ) as HTMLElement
      ).click();
      button(panel, 'Remove').click();
      expect(button(panel, 'Confirm')).toBeTruthy();
      lockIcon(panel).click();
      expect(button(panel, 'Remove')).toBeTruthy();
      expectArmed(panel, true);
      button(panel, 'Remove').click();
      expect(button(panel, 'Confirm')).toBeTruthy();
      expectArmed(panel, false);
      panel.dispose();
    });

    it('leaves another message alone while it is armed and when it lapses', async () => {
      const api = fakeApi();
      const panel = await panelWith(api);
      api.entries.mockRejectedValue(new VaultError(500, 'disk'));
      await panel.refresh();
      const before = lines(panel);
      expect(before).toHaveLength(1);
      lockIcon(panel).click();
      expect(lines(panel)).toEqual(before);
      await jest.advanceTimersByTimeAsync(ARM_LAPSE_MS);
      expect(lines(panel)).toEqual(before);
      panel.dispose();
    });
  });

  it('says nothing was created when the Create dialog is cancelled', async () => {
    mockAskSecret.mockResolvedValue({ accepted: false, value: null });
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValue(status({ initialized: false, unlocked: false }))
    });
    const panel = await panelWith(api);
    button(panel, 'Create vault').click();
    await flush();
    await flush();
    expect(api.init).not.toHaveBeenCalled();
    expect(text(panel)).not.toContain('Vault created');
    expect(successes()).toEqual([]);
  });

  it('keeps focus in the panel when the focused entry is deleted', async () => {
    mockViewEntry.mockResolvedValue('delete');
    mockConfirmDelete.mockResolvedValue(true);
    const api = fakeApi({
      entries: jest
        .fn()
        .mockResolvedValueOnce(ENTRIES)
        .mockResolvedValue(ENTRIES.filter(e => e.name !== 'nas/ugos'))
    });
    const panel = await panelWith(api);
    const row = panel.node.querySelector(
      '.jp-PasskeyVaultPanel-rowLine'
    ) as HTMLButtonElement;
    row.click();
    await flush();
    await flush();
    await flush();
    // On Refresh while the filter field is hidden, on the field while it is shown.
    expect(document.activeElement).toBe(
      panel.node.querySelector('button[title="Refresh"]')
    );
    panel.dispose();
  });

  it('puts focus on the renamed row after a rename from the Edit form', async () => {
    mockViewEntry.mockResolvedValue('edit');
    let name = 'nas/ugos';
    const api = fakeApi({
      rename: jest.fn(async (_from: string, to: string) => {
        name = to;
      }),
      entries: jest.fn(async () =>
        ENTRIES.map(e => (e.name === 'nas/ugos' ? { ...e, name } : e))
      )
    });
    const panel = await panelWith(api);
    const row = (of: string) =>
      panel.node.querySelector(`[data-focus-key="row:${of}"]`) as HTMLElement;
    const open = async (of: string) => {
      row(of).click();
      await flush();
      await flush();
      await flush();
    };
    mockEditEntry.mockResolvedValueOnce({ name: 'nas/renamed' });
    await open('nas/ugos');
    expect(api.rename).toHaveBeenCalledWith('nas/ugos', 'nas/renamed');
    expect(row('nas/renamed')).not.toBeNull();
    expect(document.activeElement).toBe(row('nas/renamed'));
    // A focus that was elsewhere at the rename stays where it was.
    const refresh = panel.node.querySelector(
      'button[title="Refresh"]'
    ) as HTMLElement;
    mockEditEntry.mockImplementationOnce(async () => {
      refresh.focus();
      return { name: 'nas/again' };
    });
    await open('nas/renamed');
    expect(row('nas/again')).not.toBeNull();
    expect(document.activeElement).toBe(refresh);
    panel.dispose();
  });

  it('puts the banner below the list, so a line that comes or goes never moves the entries', async () => {
    const panel = await panelWith(fakeApi());
    expect(
      panel.node.lastElementChild?.classList.contains(
        'jp-PasskeyVaultPanel-banner'
      )
    ).toBe(true);
  });

  it('says the entries could not be read, not that there are none', async () => {
    const panel = await panelWith(
      fakeApi({
        entries: jest.fn().mockRejectedValue(new NoAnswer())
      })
    );
    expect(text(panel)).toContain('The entries could not be read.');
    expect(text(panel)).not.toContain('No entries yet.');
  });

  it('orders categories as a reader would, whatever their case', async () => {
    const panel = await panelWith(
      fakeApi({
        entries: jest.fn().mockResolvedValue([
          { ...ENTRIES[0], category: 'Work' },
          { ...ENTRIES[1], category: 'banking' },
          { ...ENTRIES[2], category: '' }
        ])
      })
    );
    const headers = Array.from(
      panel.node.querySelectorAll('.jp-PasskeyVaultPanel-sectionLabel')
    ).map(h => h.textContent);
    expect(headers).toEqual(['banking (1)', 'Uncategorised (1)', 'Work (1)']);
  });

  it('shows two spellings of a category as one band and offers one of them, the same on every load', async () => {
    const entries = [
      { ...ENTRIES[0], name: 'a', category: 'work/x' },
      { ...ENTRIES[0], name: 'b', category: 'Work/X' },
      { ...ENTRIES[0], name: 'c', category: 'work' }
    ];
    for (const loaded of [entries, [...entries].reverse()]) {
      const panel = await panelWith(
        fakeApi({ entries: jest.fn().mockResolvedValue(loaded) })
      );
      expect(bands(panel).map(b => b.textContent)).toEqual([
        '▾work (1)',
        '▸Work/X (2)'
      ]);
      mockEditEntry.mockResolvedValue(null);
      (
        panel.node.querySelector('button[title="Add an entry"]') as HTMLElement
      ).click();
      await flush();
      expect([...mockEditEntry.mock.lastCall[3]].sort()).toEqual([
        'Work/X',
        'work'
      ]);
      // A filter that leaves only the other spelling changes no band's name.
      const filter = openFilter(panel);
      filter.value = 'a';
      filter.dispatchEvent(new Event('input'));
      expect(bands(panel).map(b => b.textContent)).toContain('▾Work/X (1)');
      panel.dispose();
    }
  });

  it('puts a category typed as Uncategorised in the band of the entries with none', async () => {
    const panel = await panelWith(
      fakeApi({
        entries: jest.fn().mockResolvedValue([
          { ...ENTRIES[0], category: 'uncategorised' },
          { ...ENTRIES[1], category: '' }
        ])
      })
    );
    expect(bands(panel).map(b => b.textContent)).toEqual([
      '▾uncategorised (2)'
    ]);
  });

  it('keeps the open category open when its spelling changes', async () => {
    const api = fakeApi({
      entries: jest.fn().mockResolvedValue([
        { ...ENTRIES[0], category: 'Other' },
        { ...ENTRIES[1], category: 'work/x' }
      ])
    });
    const panel = await panelWith(api);
    bands(panel)[1].click();
    api.entries.mockResolvedValue([
      { ...ENTRIES[0], category: 'Other' },
      { ...ENTRIES[1], category: 'Work/X' }
    ]);
    await panel.refresh();
    expect(bands(panel).map(b => b.textContent)).toEqual([
      '▸Other (1)',
      '▾Work/X (1)'
    ]);
  });

  it('opens one category at a time from its band, at the list height', async () => {
    const panel = await panelWith(fakeApi());
    harmonica(panel);
    // The first category with entries opens; every other one is its band only.
    expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
      'true',
      'false'
    ]);
    expect(viewports(panel).map(v => v.style.height)).toEqual(['156px', '0px']);
    // A folded category keeps its rows for the pull preview but leaves the tab order.
    expect(viewports(panel)[0].hasAttribute('inert')).toBe(false);
    expect(viewports(panel)[1].hasAttribute('inert')).toBe(true);
    bands(panel)[1].focus();
    bands(panel)[1].click();
    expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
      'false',
      'true'
    ]);
    expect(viewports(panel).map(v => v.style.height)).toEqual(['0px', '156px']);
    expect(viewports(panel)[0].hasAttribute('inert')).toBe(true);
    expect(viewports(panel)[1].hasAttribute('inert')).toBe(false);
    // The click keeps focus on the band it opened.
    expect(document.activeElement).toBe(bands(panel)[1]);
  });

  it('re-lays out the harmonica when a banner line goes and frees the list', async () => {
    jest.useFakeTimers();
    try {
      const panel = new VaultPanel({
        api: fakeApi(),
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      harmonica(panel);
      const list = panel.node.querySelector(
        '.jp-PasskeyVaultPanel-list'
      ) as HTMLElement;
      // A line stands in the banner, which takes 26 px of the list.
      (panel as any)._message = {
        text: 'First confirm with a passkey you already have'
      };
      Object.defineProperty(list, 'clientHeight', {
        value: 174,
        configurable: true
      });
      (panel as any)._renderBanner();
      expect(viewports(panel)[0].style.height).toBe('130px');
      // The proof is in and the line goes: the list grows back to 200 px, and the
      // open category takes the new free space instead of keeping the stale height.
      Object.defineProperty(list, 'clientHeight', {
        value: 200,
        configurable: true
      });
      panel.clearLine();
      expect(lines(panel)).toEqual([]);
      expect(viewports(panel)[0].style.height).toBe('156px');
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('finishes a fold a banner change lands in, and takes the new free space', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const list = panel.node.querySelector(
        '.jp-PasskeyVaultPanel-list'
      ) as HTMLElement;
      const [home] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      home.scrollTop = 500 - 156;
      // The first notch adds 25px of the 48px give; the second reaches it and folds.
      wheel(panel, 100);
      wheel(panel, 100);
      // Mid-fold a banner line takes 26 px of the list.
      await jest.advanceTimersByTimeAsync(100);
      (panel as any)._message = {
        text: 'First confirm with a passkey you already have'
      };
      Object.defineProperty(list, 'clientHeight', {
        value: 174,
        configurable: true
      });
      (panel as any)._renderBanner();
      // One frame later both heights come from the shrunk list: the section stack
      // never stands taller than the space it has, so 156 is gone.
      await jest.advanceTimersByTimeAsync(16);
      expect(
        viewports(panel).reduce(
          (sum, v) => sum + Number.parseInt(v.style.height, 10),
          0
        )
      ).toBeLessThanOrEqual(131);
      await jest.advanceTimersByTimeAsync(400);
      // The fold completed on the entering category, which took the new space.
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'false',
        'true'
      ]);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '130px'
      ]);
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('scrolls the open category, then folds into the next one at its last entry', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home, infra] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      // The rows scroll inside the open category before anything folds.
      expect(wheel(panel, 100).defaultPrevented).toBe(true);
      expect(home.scrollTop).toBe(100);
      // At the last entry the neighbour eases in by a quarter of the notch.
      home.scrollTop = 500 - 156;
      wheel(panel, 100);
      expect(home.style.height).toBe('131px');
      expect(infra.style.height).toBe('25px');
      // The second notch brings the pull to the 48px give: the fold starts.
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(400);
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'false',
        'true'
      ]);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '156px'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('moves a line-mode notch as 48px of scroll, then 12px of pull at the end', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home, infra] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      // Three lines, as a Firefox notch reports them: 3 x 16 px.
      wheel(panel, 3, WheelEvent.DOM_DELTA_LINE);
      expect(home.scrollTop).toBe(48);
      // At the end the same notch adds max(3px, 48px / 4) to the pull.
      home.scrollTop = 500 - 156;
      wheel(panel, 3, WheelEvent.DOM_DELTA_LINE);
      expect(infra.style.height).toBe('12px');
      expect(home.style.height).toBe('144px');
    } finally {
      jest.useRealTimers();
    }
  });

  it('folds on the wheel event that brings the pull to the 48px give length', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home, infra] = viewports(panel);
      // A 100px notch adds 25px; the second reaches the give and folds.
      expect(wheel(panel, 100).defaultPrevented).toBe(true);
      expect(home.style.height).toBe('131px');
      expect(infra.style.height).toBe('25px');
      // A pull previews the neighbour without opening it.
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'true',
        'false'
      ]);
      expect(wheel(panel, 100).defaultPrevented).toBe(true);
      // The fold starts from the heights on screen: base less the pull, and the pull.
      expect(home.style.height).toBe('108px');
      expect(infra.style.height).toBe('48px');
      await jest.advanceTimersByTimeAsync(16);
      expect(home.style.height).toBe('96px');
      expect(infra.style.height).toBe('60px');
      await jest.advanceTimersByTimeAsync(200);
      // The fold runs from those heights towards 0 and the free space.
      expect(Number.parseFloat(home.style.height)).toBeGreaterThan(0);
      expect(Number.parseFloat(home.style.height)).toBeLessThan(108);
      expect(Number.parseFloat(infra.style.height)).toBeGreaterThan(48);
      await jest.advanceTimersByTimeAsync(250);
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'false',
        'true'
      ]);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '156px'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('does not fold at 47px of pull; the next notch reaches the give', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [, infra] = viewports(panel);
      // 88px adds 22px, then a 100px notch adds 25px: 47px, one short of the give.
      wheel(panel, 88);
      expect(infra.style.height).toBe('22px');
      wheel(panel, 100);
      expect(infra.style.height).toBe('47px');
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'true',
        'false'
      ]);
      // The next 100px notch reaches the give and folds.
      wheel(panel, 100);
      expect(infra.style.height).toBe('48px');
      await jest.advanceTimersByTimeAsync(450);
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'false',
        'true'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('adds 3px for each slow touchpad event and folds on the 16th', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [, infra] = viewports(panel);
      // 8px events add their 3px floor; 15 of them stop at 45px.
      for (let n = 0; n < 15; n += 1) {
        wheel(panel, 8);
      }
      expect(infra.style.height).toBe('45px');
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'true',
        'false'
      ]);
      // The 16th reaches the 48px give.
      wheel(panel, 8);
      expect(infra.style.height).toBe('48px');
      await jest.advanceTimersByTimeAsync(450);
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'false',
        'true'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('halves the give length below an 88px base', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      // A 104px list less the two 22px bands gives a 60px base and a 30px give.
      harmonica(panel, 104);
      const [home, infra] = viewports(panel);
      expect(home.style.height).toBe('60px');
      wheel(panel, 100);
      expect(infra.style.height).toBe('25px');
      // The next notch reaches the 30px give, not 48px, and folds.
      wheel(panel, 100);
      expect(home.style.height).toBe('30px');
      expect(infra.style.height).toBe('30px');
      await jest.advanceTimersByTimeAsync(450);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '60px'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('keeps the preview 150ms idle, runs the spring from 160ms and settles under 260ms', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home, infra] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      home.scrollTop = 500 - 156;
      wheel(panel, 100);
      expect(home.style.height).toBe('131px');
      expect(infra.style.height).toBe('25px');
      // Before 160 ms idle the preview stands.
      await jest.advanceTimersByTimeAsync(150);
      expect(home.style.height).toBe('131px');
      expect(infra.style.height).toBe('25px');
      // At 160 ms the damped spring runs from the pull on screen.
      await jest.advanceTimersByTimeAsync(26);
      expect(Number.parseFloat(infra.style.height)).toBeLessThan(25);
      expect(Number.parseFloat(infra.style.height)).toBeGreaterThanOrEqual(0);
      // At 64 ms of spring time the ordered curve, not the superseded one.
      await jest.advanceTimersByTimeAsync(48);
      expect(Number.parseFloat(infra.style.height)).toBeCloseTo(
        25 * Math.exp(-8 * 0.064) * Math.cos(19 * 0.064),
        1
      );
      // It settles by 260 ms of spring time, 420 ms after the wheel, and the rows
      // never moved.
      await jest.advanceTimersByTimeAsync(196);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '156px',
        '0px'
      ]);
      expect(home.scrollTop).toBe(500 - 156);
    } finally {
      jest.useRealTimers();
    }
  });

  it('settles at 260ms of spring time, where the superseded 300ms cap would draw 1.3px', async () => {
    jest.useFakeTimers();
    const held: FrameRequestCallback[] = [];
    let raf: jest.SpyInstance | null = null;
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      home.scrollTop = 500 - 156;
      // 188px over 4 is a 47px pull, 1px under the give; the spring starts after 160ms.
      wheel(panel, 188);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '109px',
        '47px'
      ]);
      raf = jest
        .spyOn(window, 'requestAnimationFrame')
        .mockImplementation(callback => {
          held.push(callback);
          return held.length;
        });
      await jest.advanceTimersByTimeAsync(160);
      expect(held).toHaveLength(1);
      // At 240ms of spring time the curve is 1.05px past rest, so the frame runs and
      // asks for another one; nothing on screen shows the negative value.
      await jest.advanceTimersByTimeAsync(240);
      held.shift()!(Date.now());
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '156px',
        '0px'
      ]);
      // At 260ms the 260ms cap stops the spring at rest; the 300ms cap would draw
      // 1.32px and run on to 3.31px at 290ms.
      expect(held).toHaveLength(1);
      await jest.advanceTimersByTimeAsync(20);
      held.shift()!(Date.now());
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '156px',
        '0px'
      ]);
      expect(held).toHaveLength(0);
    } finally {
      raf?.mockRestore();
      jest.useRealTimers();
    }
  });

  it('cancels wheel events during the fold without changing a height', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      wheel(panel, 100);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(100);
      const before = viewports(panel).map(v => v.style.height);
      const during = wheel(panel, 100);
      expect(during.defaultPrevented).toBe(true);
      expect(viewports(panel).map(v => v.style.height)).toEqual(before);
      await jest.advanceTimersByTimeAsync(400);
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'false',
        'true'
      ]);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '156px'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('continues the swipe after the fold: the next section pulls and does not scroll', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(
        fakeApi({ entries: jest.fn().mockResolvedValue(threeCategories()) })
      );
      harmonica(panel, 222);
      const [, infra, work] = viewports(panel);
      // The first notch adds 25px, the second reaches the give and folds.
      wheel(panel, 100);
      wheel(panel, 100);
      // The fold cancels its events, but they keep the swipe going: the fold ends
      // 100ms after the last one.
      await jest.advanceTimersByTimeAsync(150);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(150);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(100);
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'false',
        'true',
        'false'
      ]);
      Object.defineProperty(infra, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      // The same swipe carries on: the next notch stretches the pull toward the
      // third section from zero, and the new section's rows do not scroll.
      expect(wheel(panel, 100).defaultPrevented).toBe(true);
      expect(infra.style.height).toBe('131px');
      expect(work.style.height).toBe('25px');
      expect(infra.scrollTop).toBe(0);
      // The next notch reaches the give and folds the third section over 400ms.
      expect(wheel(panel, 100).defaultPrevented).toBe(true);
      expect(infra.style.height).toBe('108px');
      expect(work.style.height).toBe('48px');
      await jest.advanceTimersByTimeAsync(16);
      expect(Number.parseFloat(infra.style.height)).toBeLessThan(108);
      expect(Number.parseFloat(work.style.height)).toBeGreaterThan(48);
      await jest.advanceTimersByTimeAsync(400);
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'false',
        'false',
        'true'
      ]);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '0px',
        '156px'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('continues a burst after the fold through a second fold into the third section', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWithLift(threeCategories(), 222);
      const [, infra, work] = viewports(panel);
      // A slow drag: each step adds the 3px floor, so the 16th folds. The next 25 come
      // during the fold.
      const drag = (steps: number) =>
        wheels(
          panel,
          Array.from({ length: steps }, (_, n) => 8 + (n % 2))
        );
      await drag(16);
      for (const event of await drag(25)) {
        expect(event.defaultPrevented).toBe(true);
      }
      Object.defineProperty(infra, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      // The drag goes on after the fold: it builds the pull 3px at a time and never
      // scrolls.
      for (const event of await drag(15)) {
        expect(event.defaultPrevented).toBe(true);
      }
      expect(infra.style.height).toBe('111px');
      expect(work.style.height).toBe('45px');
      expect(infra.scrollTop).toBe(0);
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'false',
        'true',
        'false'
      ]);
      // The 16th event reaches the give: the second fold animates its own 400ms
      // and ends with the third section open.
      await drag(1);
      expect(infra.style.height).toBe('108px');
      expect(work.style.height).toBe('48px');
      await jest.advanceTimersByTimeAsync(16);
      expect(Number.parseFloat(infra.style.height)).toBeLessThan(108);
      expect(Number.parseFloat(work.style.height)).toBeGreaterThan(48);
      await jest.advanceTimersByTimeAsync(400);
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'false',
        'false',
        'true'
      ]);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '0px',
        '156px'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('ends the swipe on a 160ms quiet gap: the next wheel scrolls the new section', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [, infra] = viewports(panel);
      wheel(panel, 100);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(450);
      Object.defineProperty(infra, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      // More than 160ms with no wheel event ends the swipe: the new section stays
      // at rest, and the next gesture scrolls its rows.
      await jest.advanceTimersByTimeAsync(200);
      expect(wheel(panel, 100).defaultPrevented).toBe(true);
      expect(infra.scrollTop).toBe(100);
      // The new gesture keeps scrolling: the ended swipe stays ended.
      await jest.advanceTimersByTimeAsync(50);
      expect(wheel(panel, 100).defaultPrevented).toBe(true);
      expect(infra.scrollTop).toBe(200);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '156px'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('ends the swipe at its fold when no wheel event arrives: the next wheel scrolls', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(
        fakeApi({ entries: jest.fn().mockResolvedValue(threeCategories()) })
      );
      harmonica(panel, 222);
      const [, infra] = viewports(panel);
      wheel(panel, 100);
      wheel(panel, 100);
      // No wheel event during the fold: the swipe ended with the fold, so the next
      // event is a new gesture and scrolls the open section.
      await jest.advanceTimersByTimeAsync(450);
      Object.defineProperty(infra, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      expect(wheel(panel, 100).defaultPrevented).toBe(true);
      expect(infra.scrollTop).toBe(100);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '156px',
        '0px'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('ends the continuation on a band click during the fold: the next wheel scrolls', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(
        fakeApi({ entries: jest.fn().mockResolvedValue(threeCategories()) })
      );
      harmonica(panel, 222);
      const [, infra] = viewports(panel);
      wheel(panel, 100);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(150);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(150);
      wheel(panel, 100);
      // The click clears the swipe even though the fold ignores it and runs on.
      bands(panel)[2].click();
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(100);
      Object.defineProperty(infra, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      expect(wheel(panel, 100).defaultPrevented).toBe(true);
      expect(infra.scrollTop).toBe(100);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '156px',
        '0px'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('springs a post-fold pull back and leaves the new section at rest when the swipe ends', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(
        fakeApi({ entries: jest.fn().mockResolvedValue(threeCategories()) })
      );
      harmonica(panel, 222);
      const [, infra, work] = viewports(panel);
      wheel(panel, 100);
      wheel(panel, 100);
      // The fold cancels its events, but they keep the swipe going: the fold ends
      // 100ms after the last one.
      await jest.advanceTimersByTimeAsync(150);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(150);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(100);
      Object.defineProperty(infra, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      // One event of the continued swipe builds a 25px pull.
      wheel(panel, 100);
      expect(infra.style.height).toBe('131px');
      expect(work.style.height).toBe('25px');
      // The swipe ends: the pull springs back, with no scroll and no fold.
      await jest.advanceTimersByTimeAsync(200);
      expect(Number.parseFloat(work.style.height)).toBeLessThan(25);
      await jest.advanceTimersByTimeAsync(400);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '156px',
        '0px'
      ]);
      expect(infra.scrollTop).toBe(0);
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'false',
        'true',
        'false'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('keeps the continuation across a resize: the next wheel pulls, not scrolls', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(
        fakeApi({ entries: jest.fn().mockResolvedValue(threeCategories()) })
      );
      harmonica(panel, 222);
      const [, infra, work] = viewports(panel);
      wheel(panel, 100);
      wheel(panel, 100);
      // The fold cancels its events, but they keep the swipe going: the fold ends
      // 100ms after the last one.
      await jest.advanceTimersByTimeAsync(150);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(150);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(100);
      Object.defineProperty(infra, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      // A resize inside the continuation stops any animation but must not end the
      // swipe: the next wheel still pulls the third section.
      MessageLoop.sendMessage(panel, Widget.ResizeMessage.UnknownSize);
      expect(wheel(panel, 100).defaultPrevented).toBe(true);
      expect(infra.style.height).toBe('131px');
      expect(work.style.height).toBe('25px');
      expect(infra.scrollTop).toBe(0);
    } finally {
      jest.useRealTimers();
    }
  });

  it('ends the continuation on a direction change: the next wheel scrolls, not pulls', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(
        fakeApi({ entries: jest.fn().mockResolvedValue(threeCategories()) })
      );
      harmonica(panel, 222);
      const [, infra, work] = viewports(panel);
      wheel(panel, 100);
      wheel(panel, 100);
      // The fold cancels its events, but they keep the swipe going: the fold ends
      // 100ms after the last one.
      await jest.advanceTimersByTimeAsync(150);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(150);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(100);
      Object.defineProperty(infra, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      // One notch of the continued swipe pulls the third section.
      wheel(panel, 100);
      expect(infra.style.height).toBe('131px');
      expect(work.style.height).toBe('25px');
      // The reversal ends the continuation: the downward wheel that follows scrolls
      // the open section instead of pulling the third.
      wheel(panel, -100);
      expect(wheel(panel, 100).defaultPrevented).toBe(true);
      expect(infra.scrollTop).toBe(100);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '156px',
        '0px'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('scrolls the events before the lift, and starts the glide at the first let-go event after it', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 2000,
        configurable: true
      });
      // Falling events with no lift: each scrolls its own distance and nothing glides.
      await wheels(panel, [40, 30, 20, 10]);
      expect(home.scrollTop).toBe(100);
      await jest.advanceTimersByTimeAsync(500);
      expect(home.scrollTop).toBe(100);
      // A new gesture: the lift moves nothing, and is not cancelled. The event after it
      // is, and the panel glides the rows on from there.
      const [, , , lift] = await wheels(panel, [40, 30, 20, 0]);
      expect(lift.defaultPrevented).toBe(false);
      await jest.advanceTimersByTimeAsync(16);
      expect(home.scrollTop).toBe(190);
      expect(wheel(panel, 10).defaultPrevented).toBe(true);
      expect(home.scrollTop).toBe(190);
      await jest.advanceTimersByTimeAsync(16);
      expect(home.scrollTop).toBeGreaterThan(190);
    } finally {
      jest.useRealTimers();
    }
  });

  it('never reads equal mouse notches at slowing intervals as a brake or a let-go; they pull at the list end', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home, infra] = viewports(panel);
      // Three 100px notches reach the list end at 300px.
      Object.defineProperty(home, 'scrollHeight', {
        value: 456,
        configurable: true
      });
      // Each notch comes later than the last: the velocity falls, the distance does
      // not, so every notch scrolls 100px and no glide moves the rows between them.
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(40);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(80);
      wheel(panel, 100);
      expect(home.scrollTop).toBe(300);
      await jest.advanceTimersByTimeAsync(120);
      expect(home.scrollTop).toBe(300);
      // At the list end the next, slower notch pulls the neighbour a quarter of it.
      expect(wheel(panel, 100).defaultPrevented).toBe(true);
      expect(infra.style.height).toBe('25px');
      expect(home.scrollTop).toBe(300);
    } finally {
      jest.useRealTimers();
    }
  });

  it('glides the open rows from the speed at the first let-go event, v0 x 325ms in all', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 2000,
        configurable: true
      });
      // The first event after the lift: 60px in the 64ms since the first event.
      await wheels(panel, [40, 30, 20, 0, 10]);
      expect(home.scrollTop).toBe(90);
      const total = (60 / 64) * 325;
      // The system's coast-out keeps the glide alive: an event every 16ms.
      for (let n = 0; n < 20; n++) {
        await jest.advanceTimersByTimeAsync(16);
        wheel(panel, 1);
      }
      // At one 325ms time constant the glide has covered 1 - 1/e of its distance.
      expect((home.scrollTop - 90) / total).toBeGreaterThan(0.6);
      expect((home.scrollTop - 90) / total).toBeLessThan(0.64);
      // It slows until under 1px is left, then stops, while the events continue.
      for (let n = 0; n < 140; n++) {
        await jest.advanceTimersByTimeAsync(16);
        wheel(panel, 1);
      }
      expect(Math.abs(home.scrollTop - 90 - total)).toBeLessThan(1);
      const rest = home.scrollTop;
      await jest.advanceTimersByTimeAsync(500);
      expect(home.scrollTop).toBe(rest);
    } finally {
      jest.useRealTimers();
    }
  });

  it('cancels the let-go events during the glide: their distance never adds to it', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 2000,
        configurable: true
      });
      await wheels(panel, [40, 30, 20, 0, 10]);
      // The tail the operating system sends on is cancelled and moves nothing.
      for (const event of await wheels(panel, [8, 6, 4, 2])) {
        expect(event.defaultPrevented).toBe(true);
      }
      // The tail keeps the glide alive; its own distances never add to the glide's.
      for (let n = 0; n < 140; n++) {
        await jest.advanceTimersByTimeAsync(16);
        wheel(panel, 1);
      }
      expect(Math.abs(home.scrollTop - 90 - (60 / 64) * 325)).toBeLessThan(1);
    } finally {
      jest.useRealTimers();
    }
  });

  it('stops the glide 50ms after the last let-go event; a later let-go event restarts the stop', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 2000,
        configurable: true
      });
      // A let-go run 16ms apart: the first event starts the glide, the others keep it.
      await wheels(panel, [40, 30, 20, 0, 10, 9, 8, 7]);
      const along = home.scrollTop;
      expect(along).toBeGreaterThan(90);
      // A later let-go event 16ms on restarts the 50ms stop: 98ms after the first
      // let-go the rows still move.
      await jest.advanceTimersByTimeAsync(16);
      wheel(panel, 6);
      await jest.advanceTimersByTimeAsync(34);
      const restarted = home.scrollTop;
      expect(restarted).toBeGreaterThan(along);
      // With no later event the glide stops at 50ms; its frame never runs after.
      await jest.advanceTimersByTimeAsync(16);
      const stopped = home.scrollTop;
      await jest.advanceTimersByTimeAsync(500);
      expect(home.scrollTop).toBe(stopped);
    } finally {
      jest.useRealTimers();
    }
  });

  it('lays out once when the list grew with no resize or render, then the glide scrolls the rows', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      // The last layout had no room for the rows, so every base height is 0.
      harmonica(panel, 0);
      const list = panel.node.querySelector(
        '.jp-PasskeyVaultPanel-list'
      ) as HTMLElement;
      const [home] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 1000,
        configurable: true
      });
      // A step while the list has no room starts the swipe and moves nothing.
      wheel(panel, 40);
      // The list gets room without a resize message, a redraw or a band click.
      Object.defineProperty(list, 'clientHeight', {
        value: 200,
        configurable: true
      });
      // The lift, then the swipe's first let-go event: the handler reads the rest
      // position before it lays out and writes, and the glide reads no layout after
      // that write.
      const watcher = watchFrames(panel);
      try {
        watcher.watch(() => {
          wheel(panel, 0);
          expect(wheel(panel, 10).defaultPrevented).toBe(true);
        });
        expect(watcher.late).toEqual([]);
      } finally {
        watcher.restore();
      }
      // The let-go starts the glide; its frames scroll the rows.
      expect(home.scrollTop).toBe(0);
      await jest.advanceTimersByTimeAsync(100);
      expect(home.scrollTop).toBeGreaterThan(0);
    } finally {
      jest.useRealTimers();
    }
  });

  it('stops the glide at the list end and leaves no pull', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home, infra] = viewports(panel);
      // The rows end 100px down: the 305px glide passes the end in one frame.
      Object.defineProperty(home, 'scrollHeight', {
        value: 256,
        configurable: true
      });
      await wheels(panel, [40, 30, 20, 0, 10]);
      // The tail arrives at the list end: read as the hand, each event would pull 3px.
      for (const event of await wheels(panel, [8, 6, 4, 2])) {
        expect(event.defaultPrevented).toBe(true);
      }
      expect(home.scrollTop).toBe(100);
      expect(infra.style.height).toBe('0px');
      await jest.advanceTimersByTimeAsync(500);
      expect(home.scrollTop).toBe(100);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '156px',
        '0px'
      ]);
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'true',
        'false'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('stops the glide at a new movement in the same direction and scrolls its first event', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 2000,
        configurable: true
      });
      await wheels(panel, [40, 30, 20, 0, 10, 9, 8, 7, 6]);
      await jest.advanceTimersByTimeAsync(16);
      // The finger is back: 36px in two steps, after 13px in two steps.
      const top = home.scrollTop;
      expect(top).toBeGreaterThan(100);
      wheel(panel, 30);
      expect(home.scrollTop).toBe(top + 30);
      await jest.advanceTimersByTimeAsync(500);
      expect(home.scrollTop).toBe(top + 30);
    } finally {
      jest.useRealTimers();
    }
  });

  it('turns one section at most from a 60 Hz decaying tail at the list end, while no lift was seen', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(
        fakeApi({ entries: jest.fn().mockResolvedValue(threeCategories()) })
      );
      harmonica(panel, 222);
      // The three events of the hand pull the neighbour 27.5px.
      await wheels(panel, [40, 40, 30]);
      const t0 = Date.now();
      // The tail's own times are 1000/60 ms apart; the clock at dispatch reads whole
      // milliseconds, 16, 17 and 17 in turn.
      for (let n = 0; n < 60; n++) {
        await jest.advanceTimersByTimeAsync([16, 17, 17][n % 3]);
        wheel(
          panel,
          20 * 0.955 ** n,
          WheelEvent.DOM_DELTA_PIXEL,
          0,
          t0 + ((n + 1) * 1000) / 60
        );
      }
      await jest.advanceTimersByTimeAsync(1000);
      // Its first events read as the hand, and turn one section.
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'false',
        'true',
        'false'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('keeps equal events after a fall as a brake: at the list end they neither pull nor fold', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      // The four events of the hand pull 32.5px. The equal 10px events after them do
      // not raise the speed again, so the brake stays one.
      await wheels(panel, [40, 40, 30, 20]);
      await wheels(panel, Array(30).fill(10));
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'true',
        'false'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('stops the glide at a direction change and scrolls that event', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 2000,
        configurable: true
      });
      await wheels(panel, [40, 30, 20, 0, 10]);
      await jest.advanceTimersByTimeAsync(32);
      const top = home.scrollTop;
      expect(top).toBeGreaterThan(100);
      wheel(panel, -10);
      expect(home.scrollTop).toBe(top - 10);
      await jest.advanceTimersByTimeAsync(500);
      expect(home.scrollTop).toBe(top - 10);
    } finally {
      jest.useRealTimers();
    }
  });

  it.each([
    // No coast-out speed is known yet.
    ['over 500ms', [10], 501],
    // The coast-out slows down to 1px in 48ms, so it would move 3px in the gap.
    [
      'over 160ms, in which the coast-out would move less than 8px',
      [10, 9, 8, 7, 6, 5, 4, 3, 2, 1],
      161
    ]
  ])(
    'starts a new movement after a gap of %s, and scrolls that event',
    async (_, tail, gap) => {
      jest.useFakeTimers();
      try {
        const panel = await panelWith(fakeApi());
        harmonica(panel);
        const [home] = viewports(panel);
        Object.defineProperty(home, 'scrollHeight', {
          value: 2000,
          configurable: true
        });
        await wheels(panel, [40, 30, 20, 0, ...tail]);
        if (tail.length > 1) {
          await jest.advanceTimersByTimeAsync(48);
          wheel(panel, 1);
        }
        await jest.advanceTimersByTimeAsync(gap);
        // The glide stopped 50 ms after the last let-go event; the gap event starts a
        // new movement and scrolls it.
        const top = home.scrollTop;
        expect(top).toBeGreaterThan(100);
        expect(top).toBeLessThan(90 + (60 / 64) * 325 - 30);
        wheel(panel, 5);
        expect(home.scrollTop).toBe(top + 5);
        await jest.advanceTimersByTimeAsync(500);
        expect(home.scrollTop).toBe(top + 5);
      } finally {
        jest.useRealTimers();
      }
    }
  );

  it.each(STOPS)(
    'stops the glide at %s; no later event of that swipe starts another, nor when it comes before the first let-go event',
    async (_, stop) => {
      jest.useFakeTimers();
      try {
        for (const early of [false, true]) {
          const panel = await panelWith(
            fakeApi({ entries: jest.fn().mockResolvedValue(threeCategories()) })
          );
          harmonica(panel, 222);
          rows(panel, 4000);
          // A fast flick: the panel glides home from the event after the lift.
          await wheels(panel, [200, 180, 160, 0, ...(early ? [] : [140])]);
          await jest.advanceTimersByTimeAsync(8);
          await jest.advanceTimersByTimeAsync(8);
          const top = viewports(panel)[0].scrollTop;
          expect(top > 540).toBe(!early);
          stop(panel);
          // A redraw makes new lists.
          rows(panel, 4000);
          const before = shown(panel);
          // The system keeps sending the coast-out.
          for (const event of await wheels(panel, [120, 100, 80, 60])) {
            expect(event.defaultPrevented).toBe(true);
          }
          await jest.advanceTimersByTimeAsync(500);
          expect(shown(panel)).toEqual(before);
          panel.dispose();
        }
      } finally {
        jest.useRealTimers();
      }
    }
  );

  it('neither pulls nor folds after the lift at the list end; the pull on screen springs back 160ms after the last event', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home, infra] = viewports(panel);
      // jsdom's scrollHeight is 0: the open list is at its end. Two 40px events of the
      // hand pull 10px each, and the third one 7.5px. Then the finger lifts.
      await wheels(panel, [40, 40, 30, 0]);
      expect(infra.style.height).toBe('27.5px');
      // The coast-out takes 480ms; read as the hand, each event would pull 3px or more.
      const tail = Array.from({ length: 30 }, (_, n) => 20 - n / 2);
      for (const event of await wheels(panel, tail)) {
        expect(event.defaultPrevented).toBe(true);
      }
      expect(infra.style.height).toBe('27.5px');
      expect(home.style.height).toBe('128.5px');
      // The coast-out is no idle time: the pull holds until 160ms after it.
      await jest.advanceTimersByTimeAsync(150);
      expect(infra.style.height).toBe('27.5px');
      await jest.advanceTimersByTimeAsync(500);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '156px',
        '0px'
      ]);
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'true',
        'false'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('restarts the 160ms idle spring at a let-go after the spring has started', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [, infra] = viewports(panel);
      await wheels(panel, [40, 40, 30, 0]);
      expect(infra.style.height).toBe('27.5px');
      // The 160ms timer has fired and the spring runs; the first post-lift step reads
      // let-go, and it restarts the idle spring from the pull on screen.
      await jest.advanceTimersByTimeAsync(170);
      wheel(panel, 20);
      await jest.advanceTimersByTimeAsync(100);
      expect(Number.parseFloat(infra.style.height)).toBeGreaterThan(1);
    } finally {
      jest.useRealTimers();
    }
  });

  it('settles a pull whose spring a late let-go re-arms in its negative half', async () => {
    jest.useFakeTimers();
    try {
      const api = fakeApi();
      const panel = await panelWith(api);
      harmonica(panel);
      const [home] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      home.scrollTop = 344;
      // 188px over 4 is a 47px pull, 1px under the give; the finger lifts 16ms later.
      wheel(panel, 188);
      await jest.advanceTimersByTimeAsync(16);
      wheel(panel, 0);
      // 256ms on, the spring has started and its cosine has gone negative; a late step
      // reads let-go and re-arms the idle spring from that negative amount.
      await jest.advanceTimersByTimeAsync(256);
      wheel(panel, 20);
      await jest.advanceTimersByTimeAsync(200);
      // No frame is left to settle the pull: the refresh must draw, not defer.
      api.entries.mockResolvedValue([
        ...ENTRIES,
        { ...ENTRIES[0], name: 'home/two', category: 'home' }
      ]);
      await panel.refresh();
      expect(text(panel)).toContain('home/two');
    } finally {
      jest.useRealTimers();
    }
  });

  it('neither scrolls nor pulls the new section after the lift, right after a fold', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(
        fakeApi({ entries: jest.fn().mockResolvedValue(threeCategories()) })
      );
      harmonica(panel, 222);
      const [, infra] = viewports(panel);
      Object.defineProperty(infra, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      // Two events fold to the second section; the finger lifts as the fold starts.
      wheel(panel, 100);
      wheel(panel, 100);
      wheel(panel, 0);
      // The coast-out goes on through the 400ms fold and 240ms past it. Read as the
      // hand, each event after the fold would pull 5px or more and fold again.
      const tail = Array.from({ length: 40 }, (_, n) => 60 - n);
      for (const event of await wheels(panel, tail)) {
        expect(event.defaultPrevented).toBe(true);
      }
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'false',
        'true',
        'false'
      ]);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '156px',
        '0px'
      ]);
      // No glide either: the new section's rows stay at their top.
      await jest.advanceTimersByTimeAsync(500);
      expect(infra.scrollTop).toBe(0);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '156px',
        '0px'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('drops the preview on a direction change', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home, infra] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      home.scrollTop = 500 - 156;
      wheel(panel, 100);
      expect(infra.style.height).toBe('25px');
      // Upward the shrunken list can still scroll: the preview drops and the rows move.
      expect(wheel(panel, -100).defaultPrevented).toBe(true);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '156px',
        '0px'
      ]);
      expect(home.scrollTop).toBe(500 - 156 - 100);
      // At the end of the last section nothing else moves, and the preview still drops.
      bands(panel)[1].click();
      wheel(panel, -100);
      expect(home.style.height).toBe('25px');
      expect(wheel(panel, 100).defaultPrevented).toBe(true);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '156px'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it('folds upward into the previous category and pins its list to the bottom', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home, infra] = viewports(panel);
      // Open the last category from its band, at the top of its rows.
      bands(panel)[1].click();
      Object.defineProperty(home, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      // Upward from the first entry previews the previous category's last rows.
      expect(wheel(panel, -100).defaultPrevented).toBe(true);
      expect(home.style.height).toBe('25px');
      expect(infra.style.height).toBe('131px');
      expect(home.scrollTop).toBe(500);
      // The second notch reaches the give and folds up over 400ms.
      expect(wheel(panel, -100).defaultPrevented).toBe(true);
      expect(home.style.height).toBe('48px');
      await jest.advanceTimersByTimeAsync(450);
      expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
        'true',
        'false'
      ]);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '156px',
        '0px'
      ]);
      // The fold pins the entering list to its bottom.
      expect(home.scrollTop).toBe(500);
    } finally {
      jest.useRealTimers();
    }
  });

  it('reads no layout after a write inside a frame of the spring, the fold and the glide', async () => {
    jest.useFakeTimers();
    try {
      for (const run of [
        // The spring: a pull at the list end springs back after 160ms idle.
        async (panel: VaultPanel) => {
          viewports(panel)[0].scrollTop = 2000 - 156;
          wheel(panel, 100);
        },
        // The fold: the second notch at the list end reaches the give.
        async (panel: VaultPanel) => {
          viewports(panel)[0].scrollTop = 2000 - 156;
          wheel(panel, 100);
          wheel(panel, 100);
        },
        // The glide: the event after the lift starts it, and the events keep it alive.
        async (panel: VaultPanel) => {
          await wheels(panel, [40, 30, 20, 0, 10]);
          for (let n = 0; n < 20; n++) {
            await jest.advanceTimersByTimeAsync(16);
            wheel(panel, 1);
          }
        }
      ]) {
        const panel = await panelWith(fakeApi());
        harmonica(panel);
        for (const viewport of viewports(panel)) {
          Object.defineProperty(viewport, 'scrollHeight', {
            value: 2000,
            configurable: true
          });
        }
        const frames = watchFrames(panel);
        try {
          await run(panel);
          await jest.advanceTimersByTimeAsync(3000);
          // Each animation ran its frames to its end, one pending at a time; the
          // spring is the shortest at 5 frames.
          expect(frames.ran()).toBeGreaterThanOrEqual(5);
          expect(frames.most()).toBe(1);
          expect(frames.pending.size).toBe(0);
          expect(frames.late).toEqual([]);
        } finally {
          frames.restore();
          panel.dispose();
        }
      }
    } finally {
      jest.useRealTimers();
    }
  });

  it("keeps one frame pending: a fold that starts during a glide cancels the glide's frame", async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const [home] = viewports(panel);
      // The rows end 157px down. Eighty ms after its start at 90px, the glide is less
      // than 1px short of that, so the list is at its end and the glide still runs.
      Object.defineProperty(home, 'scrollHeight', {
        value: 313,
        configurable: true
      });
      const frames = watchFrames(panel);
      try {
        await wheels(panel, [40, 30, 20, 0, 10, 9, 8, 7, 6]);
        await jest.advanceTimersByTimeAsync(16);
        expect(home.scrollTop).toBeGreaterThan(156);
        expect(home.scrollTop).toBeLessThan(157);
        expect(frames.pending.size).toBe(1);
        // A 200px step starts a new movement: at the list end its pull reaches the
        // give and folds on the same event.
        wheel(panel, 200);
        expect(frames.pending.size).toBe(1);
        expect(frames.most()).toBe(1);
        await jest.advanceTimersByTimeAsync(450);
        expect(viewports(panel).map(v => v.style.height)).toEqual([
          '0px',
          '156px'
        ]);
        expect(frames.pending.size).toBe(0);
        expect(frames.late).toEqual([]);
      } finally {
        frames.restore();
        panel.dispose();
      }
    } finally {
      jest.useRealTimers();
    }
  });

  it('scales a fold onto the list a banner shrinks mid-fold, reading no layout in its frames', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const list = panel.node.querySelector(
        '.jp-PasskeyVaultPanel-list'
      ) as HTMLElement;
      let listHeight = 200;
      Object.defineProperty(list, 'clientHeight', {
        get: () => listHeight,
        configurable: true
      });
      const [home] = viewports(panel);
      Object.defineProperty(home, 'scrollHeight', {
        value: 500,
        configurable: true
      });
      home.scrollTop = 500 - 156;
      const frames = watchFrames(panel);
      try {
        wheel(panel, 100);
        wheel(panel, 100);
        await jest.advanceTimersByTimeAsync(100);
        // Mid-fold a banner line takes 26 px of the list; the banner reads its height.
        (panel as any)._message = {
          text: 'First confirm with a passkey you already have'
        };
        listHeight = 174;
        (panel as any)._renderBanner();
        await jest.advanceTimersByTimeAsync(16);
        expect(
          viewports(panel).reduce(
            (sum, v) => sum + Number.parseInt(v.style.height, 10),
            0
          )
        ).toBeLessThanOrEqual(131);
        await jest.advanceTimersByTimeAsync(400);
        expect(viewports(panel).map(v => v.style.height)).toEqual([
          '0px',
          '130px'
        ]);
        expect(frames.ran()).toBeGreaterThan(5);
        expect(frames.late).toEqual([]);
      } finally {
        frames.restore();
        panel.dispose();
      }
    } finally {
      jest.useRealTimers();
    }
  });

  it('measures the bands with their carets drawn and their fractional heights, so the last band ends on the list bottom', async () => {
    // As in Chromium: the list 200 px, a band 19.625 px before its caret glyph lands
    // and 20.625 px after; a viewport reads 0.
    const rect = jest
      .spyOn(Element.prototype, 'getBoundingClientRect')
      .mockImplementation(function (this: Element) {
        const height = this.classList.contains('jp-PasskeyVaultPanel-list')
          ? 200
          : this.classList.contains('jp-PasskeyVaultPanel-section')
            ? this.querySelector('.jp-PasskeyVaultPanel-caret')?.textContent
              ? 20.625
              : 19.625
            : 0;
        return { height } as DOMRect;
      });
    try {
      // A fresh render measures once, in _fillList, before any resize or band click.
      const panel = await panelWith(fakeApi());
      // The open category takes the list less both bands as painted: 200 - 2 * 20.625.
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '158.75px',
        '0px'
      ]);
      panel.dispose();
    } finally {
      rect.mockRestore();
    }
  });

  it.each([
    [22, 200],
    [21.625, 200.4]
  ])(
    'measures the bands after a resize stops a fold, so the last band ends on the list bottom: bands %d px, the list %d px',
    async (band, list) => {
      jest.useFakeTimers();
      const rect = stubLayout(band, list);
      try {
        const panel = await panelWith(fakeApi());
        MessageLoop.sendMessage(panel, Widget.ResizeMessage.UnknownSize);
        wheel(panel, 100);
        wheel(panel, 100);
        await jest.advanceTimersByTimeAsync(100);
        MessageLoop.sendMessage(panel, Widget.ResizeMessage.UnknownSize);
        // The leaving section, still in focus, takes the list less both bands.
        expect(viewports(panel)[1].style.height).toBe('0px');
        const stack = stackHeight(panel) - list;
        expect(stack).toBeLessThan(1e-9);
        expect(stack).toBeGreaterThan(-0.5);
        panel.dispose();
      } finally {
        rect.mockRestore();
        jest.useRealTimers();
      }
    }
  );

  it('measures the list when a wheel starts a fold, so a list that shrank with no resize takes the new free space', async () => {
    jest.useFakeTimers();
    try {
      const panel = await panelWith(fakeApi());
      harmonica(panel);
      const list = panel.node.querySelector(
        '.jp-PasskeyVaultPanel-list'
      ) as HTMLElement;
      // A status line wraps: the list is 174px, and no resize message comes.
      Object.defineProperty(list, 'clientHeight', {
        value: 174,
        configurable: true
      });
      wheel(panel, 100);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(400);
      expect(viewports(panel).map(v => v.style.height)).toEqual([
        '0px',
        '130px'
      ]);
    } finally {
      jest.useRealTimers();
    }
  });

  it.each([
    [22, 200],
    [21.625, 200.4]
  ])(
    'fills the list with the section stack in every fold frame, so the last band ends on the list bottom: bands %d px, the list %d px',
    async (band, list) => {
      jest.useFakeTimers();
      const rect = stubLayout(band, list);
      const raf = window.requestAnimationFrame;
      const stacks: number[] = [];
      let panel: VaultPanel | null = null;
      const frame = jest
        .spyOn(window, 'requestAnimationFrame')
        .mockImplementation(callback =>
          raf(time => {
            callback(time);
            if (panel) {
              stacks.push(stackHeight(panel) - list);
            }
          })
        );
      try {
        panel = await panelWith(
          fakeApi({ entries: jest.fn().mockResolvedValue(threeCategories()) })
        );
        MessageLoop.sendMessage(panel, Widget.ResizeMessage.UnknownSize);
        // home folds into infra; work stays folded at the bottom, its line on the list's last px.
        wheel(panel, 100);
        wheel(panel, 100);
        await jest.advanceTimersByTimeAsync(450);
        expect(stacks.length).toBeGreaterThan(20);
        // Past the list, the list clips the last band's line; short, a strip shows under it.
        expect(Math.max(...stacks)).toBeLessThan(1e-9);
        expect(Math.min(...stacks)).toBeGreaterThan(-0.5);
        expect(viewports(panel).map(v => v.style.height === '0px')).toEqual([
          true,
          false,
          true
        ]);
        panel.dispose();
      } finally {
        frame.mockRestore();
        rect.mockRestore();
        jest.useRealTimers();
      }
    }
  );

  describe('on the recorded swipes', () => {
    const ROWS = 100000; // px of rows in each list
    const MIDDLE = 50000; // px: a scroll position with rows on both sides

    /** Where the reader starts the later movements of these recordings. */
    const LATER: Record<string, number[]> = {
      'trace-1': [43, 85, 129, 176],
      'trace-2': [49, 93, 137, 179, 236],
      'trace-4': [53],
      'trace-5': [41]
    };

    /** The scroll position at which a list is at its end. */
    const end = (dir: number): number => (dir > 0 ? ROWS - 156 : 0);

    /** A panel with `count` categories, with this one open in the middle of its rows. */
    async function panelOn(
      count: number,
      open: number,
      lift = true
    ): Promise<VaultPanel> {
      const entries = categories(count);
      const height = 156 + 22 * count;
      const panel = lift
        ? await panelWithLift(entries, height)
        : await panelWith(
            fakeApi({ entries: jest.fn().mockResolvedValue(entries) })
          );
      harmonica(panel, height);
      bands(panel)[open].click();
      rows(panel, ROWS);
      viewports(panel)[open].scrollTop = MIDDLE;
      return panel;
    }

    /** One list open, the others folded. */
    const only = (count: number, open: number) => ({
      heights: Array.from({ length: count }, (_, i) =>
        i === open ? '156px' : '0px'
      ),
      open: Array.from({ length: count }, (_, i) => i === open)
    });

    beforeEach(() => {
      jest.useFakeTimers();
    });

    afterEach(() => {
      jest.useRealTimers();
    });

    it('nothing after a lift pulls or folds, for every movement, with the list end reached at its lift', async () => {
      let lifts = 0;
      for (const { id, events } of recordings.traces) {
        const panel = await panelOn(3, 1);
        const [, list] = viewports(panel);
        const later = LATER[id] ?? [];
        // From each lift to the next movement, the direction before it; 0 elsewhere.
        let dir = 0;
        const after = events.map(([, deltaY], at) => {
          if (!deltaY) {
            lifts += 1;
            dir = Math.sign(events[at - 1][1]);
          } else if (later.includes(at)) {
            dir = 0;
          }
          return dir;
        });
        const log = replay(panel, events, at => {
          if (!events[at][1]) {
            list.scrollTop = end(after[at]);
          } else if (later.includes(at)) {
            list.scrollTop = MIDDLE;
          }
        });
        for (const [at, { now }] of log.entries()) {
          if (after[at]) {
            const tops = [0, end(after[at]), 0];
            expect({ id, at, ...now }).toEqual({ id, at, ...only(3, 1), tops });
          }
        }
        await jest.advanceTimersByTimeAsync(1000);
        expect(shown(panel)).toMatchObject(only(3, 1));
        panel.dispose();
      }
      expect(lifts).toBe(99);
    }, 60000);

    it('nothing pulls or folds when second-trace-31 goes on 13.6 ms after second-trace-30, the silence by the frame times', async () => {
      const flick = recording('second-trace-30');
      const events = then(flick, 13.6, recording('second-trace-31'));
      const lift = events.findIndex(event => !event[1]);
      const panel = await panelOn(3, 1);
      const log = replay(panel, events, at => {
        if (at === lift) {
          viewports(panel)[1].scrollTop = end(1);
        }
      });
      await jest.advanceTimersByTimeAsync(1000);
      for (const now of [...log.slice(lift).map(l => l.now), shown(panel)]) {
        expect(now).toEqual({ ...only(3, 1), tops: [0, end(1), 0] });
      }
      panel.dispose();
    });

    it.each([
      [20, 'down into the last', 1],
      [50, 'down into the last', 1],
      [130, 'down into the last', 1],
      [20, 'up into the first', -1],
      [50, 'up into the first', -1],
      [130, 'up into the first', -1]
    ])(
      'DEF-PANEL-140: a movement %d ms after the coast-out of a fold %s section scrolls the rows on the event that starts it',
      async (ms, _, dir) => {
        const [from, to] = dir > 0 ? [0, 1] : [1, 0];
        const flick = turned(recording('trace-6'), dir);
        for (const id of ['trace-7', 'trace-8']) {
          const events = then(flick, ms, turned(recording(id), dir));
          const [first, start] = starts(events, true);
          expect([first, start - flick.length < 2]).toEqual([0, true]);
          const panel = await panelOn(2, from);
          viewports(panel)[from].scrollTop = end(dir);
          const log = replay(panel, events);
          // The flick turned the section, and its coast-out moved no rows.
          const rest = dir > 0 ? 0 : ROWS;
          for (const { now } of log.slice(flick.length - 5, start)) {
            expect(now).toMatchObject(only(2, to));
            expect(now.tops[to]).toBe(rest);
          }
          expect(log[start].event.defaultPrevented).toBe(true);
          expect(log[start].now).toMatchObject(only(2, to));
          expect(log[start].now.tops[to]).toBe(rest + events[start][1]);
          panel.dispose();
        }
      }
    );

    it.each([
      ['down into the last', 1],
      ['up into the first', -1]
    ])(
      'DEF-PANEL-140: the same movement goes on after a fold %s section: the finger scrolls the rows, and after the lift nothing does',
      async (_, dir) => {
        const [from, to] = dir > 0 ? [0, 1] : [1, 0];
        // 30 to 32px steps fold after 7 events. A fast fall at the end is a brake, so
        // the coast-out reads as a brake too.
        for (const tail of [
          [30, 31, 0, 29, 28, 27],
          [8, 7, 6, 5, 0, 4, 3, 2]
        ]) {
          const panel = await panelOn(2, from);
          viewports(panel)[from].scrollTop = end(dir);
          await wheels(
            panel,
            Array.from({ length: 34 }, (_, n) => dir * (30 + (n % 3)))
          );
          const finger = tail.indexOf(0);
          const top = viewports(panel)[to].scrollTop;
          expect(shown(panel)).toMatchObject(only(2, to));
          expect(top).not.toBe(dir > 0 ? 0 : ROWS);
          let sum = 0;
          for (const [at, deltaY] of tail.entries()) {
            const [event] = await wheels(panel, [dir * deltaY]);
            expect(event.defaultPrevented).toBe(deltaY !== 0);
            sum += at < finger ? dir * deltaY : 0;
            expect(viewports(panel)[to].scrollTop).toBe(top + sum);
          }
          await jest.advanceTimersByTimeAsync(1000);
          expect(viewports(panel)[to].scrollTop).toBe(top + sum);
          expect(shown(panel)).toMatchObject(only(2, to));
          panel.dispose();
        }
      }
    );

    it('right after a fold with a next section, a brake and its coast-out move nothing', async () => {
      const panel = await panelOn(3, 0);
      viewports(panel)[0].scrollTop = end(1);
      // 30 to 32px steps fold after 7 events. The last two come after the fold, and the
      // two short steps after them are still the hand: these four pull the third section.
      await wheels(panel, [
        ...Array.from({ length: 34 }, (_, n) => 30 + (n % 3)),
        8,
        7
      ]);
      const before = shown(panel);
      expect(before).toEqual({
        heights: ['0px', '134.5px', '21.5px'],
        open: [false, true, false],
        tops: [ROWS, 0, 0]
      });
      // The speed has fallen by half within 50 ms: a brake, also after the lift.
      for (const event of await wheels(panel, [6, 5, 4, 3])) {
        expect(event.defaultPrevented).toBe(true);
      }
      await wheels(panel, [0, 2, 1]);
      expect(shown(panel)).toEqual(before);
      await jest.advanceTimersByTimeAsync(1000);
      expect(shown(panel)).toEqual({ ...only(3, 1), tops: [ROWS, 0, 0] });
      panel.dispose();
    });

    it.each([
      ['trace-1', 0],
      ['trace-1', 43],
      ['trace-1', 85],
      ['trace-1', 129],
      ['trace-1', 176],
      ['trace-2', 0],
      ['trace-2', 49],
      ['trace-2', 93],
      ['trace-2', 137],
      ['trace-2', 179],
      ['trace-2', 236],
      ['trace-3', 0],
      ['trace-4', 0],
      ['trace-4', 53],
      ['trace-5', 0],
      ['trace-5', 41]
    ])(
      '%s: the movement that starts at #%d scrolls the rows, or pulls at the list end, on that event',
      async (id, start) => {
        const events = recording(id);
        const deltaY = events[start][1];
        const dir = Math.sign(deltaY);
        for (const atEnd of [false, true]) {
          const panel = await panelOn(3, 1);
          const [, list] = viewports(panel);
          const log = replay(panel, events.slice(0, start + 1), at => {
            if (at === start && atEnd) {
              list.scrollTop = end(dir);
            }
          });
          const { was, now } = log[start];
          if (atEnd) {
            const pull = Math.min(48, Math.max(3, Math.abs(deltaY) / 4));
            expect(was).toMatchObject(only(3, 1));
            expect(now.heights[1]).toBe(`${156 - pull}px`);
            expect(now.heights[1 + dir]).toBe(`${pull}px`);
          } else {
            expect(now.tops[1]).toBe(was.tops[1] + deltaY);
            // A glide of the movement before it is over.
            await jest.advanceTimersByTimeAsync(1000);
            expect(list.scrollTop).toBe(was.tops[1] + deltaY);
          }
          panel.dispose();
        }
      }
    );

    it.each([
      ['down', 'the same', 1, 1],
      ['down', 'the other', 1, -1],
      ['up', 'the same', -1, -1],
      ['up', 'the other', -1, 1]
    ])(
      'a new movement 100 ms into a fold %s, %s way, ends the fold at once and acts',
      async (_, __, dir, next) => {
        // trace-26 folds at #2; its coast-out goes on until the next movement.
        const all = turned(recording('trace-26'), dir);
        const fold = all[2][0];
        const flick = all.filter(event => event[0] < fold + 100);
        const events = then(
          flick,
          fold + 100 - flick[flick.length - 1][0],
          turned(recording('trace-9'), next)
        );
        const start = flick.length;
        expect(starts(events, true)).toEqual([0, start]);
        const from = 2;
        const to = from + dir;
        const panel = await panelOn(5, from);
        viewports(panel)[from].scrollTop = end(dir);
        const log = replay(panel, events.slice(0, start + 1));
        const { was, now, event } = log[start];
        // 100 ms into the fold, the two lists share the height.
        expect(was.heights.filter(height => height !== '0px')).toHaveLength(2);
        expect(was.open.filter(open => open)).toHaveLength(2);
        expect(event.defaultPrevented).toBe(true);
        expect(now.open).toEqual(only(5, to).open);
        expect(
          viewports(panel).map(viewport => viewport.hasAttribute('inert'))
        ).toEqual(now.open.map(open => !open));
        const deltaY = events[start][1];
        if (next === dir) {
          // The new section's rows scroll from where the fold leaves them.
          expect(now.heights).toEqual(only(5, to).heights);
          expect(now.tops[to]).toBe((dir > 0 ? 0 : ROWS - 156) + deltaY);
        } else {
          // At that end, the movement pulls the section that the fold left.
          const pull = Math.abs(deltaY) / 4;
          expect(now.heights[from]).toBe(`${pull}px`);
          expect(now.heights[to]).toBe(`${156 - pull}px`);
        }
        // The fold is over: after this movement, the same section is open.
        await jest.advanceTimersByTimeAsync(1000);
        expect(shown(panel)).toMatchObject(only(5, to));
        panel.dispose();
      }
    );

    it.each([35, 49, 53, 54])(
      'second-trace-%d, whose lift comes in a brake: the rows follow its events, also after the lift, and never glide',
      async n => {
        const events = recording(`second-trace-${n}`);
        const panel = await panelOn(3, 1);
        const [, list] = viewports(panel);
        const log = replay(panel, events);
        let top = MIDDLE;
        for (const [at, { was, now }] of log.entries()) {
          expect(was.tops[1]).toBe(top);
          top += events[at][1];
          expect(now.tops[1]).toBe(top);
        }
        await jest.advanceTimersByTimeAsync(2000);
        expect(list.scrollTop).toBe(top);
        panel.dispose();
      }
    );

    it.each(STOPS)(
      'the coast-out of a brake held at the lift scrolls no rows after %s',
      async (_, stop) => {
        const events = turned(recording('second-trace-53'), 1);
        const lift = events.findIndex(event => !event[1]);
        const panel = await panelOn(3, 0);
        let top = 0;
        const log = replay(panel, events, at => {
          if (at === lift + 5) {
            top = viewports(panel)[0].scrollTop;
            stop(panel);
            // A redraw makes new lists.
            rows(panel, ROWS);
          }
        });
        // The coast-out scrolled the rows until then.
        expect(top - log[lift].now.tops[0]).toBeGreaterThan(20);
        for (const { now } of log.slice(lift + 5)) {
          expect(now).toEqual(log[lift + 5].was);
        }
        panel.dispose();
      }
    );

    it('after a resize a brake scrolls the rows only while it is the finger, so not without the signal', async () => {
      for (const lift of [true, false]) {
        const panel = await panelOn(3, 1, lift);
        const [, list] = viewports(panel);
        // At 8px the speed has fallen by half within 50 ms.
        await wheels(panel, [60, 61, 62, 60, 61, 20, 10, 9, 8]);
        MessageLoop.sendMessage(panel, Widget.ResizeMessage.UnknownSize);
        const top = list.scrollTop;
        expect(top).toBe(MIDDLE + 351);
        await wheels(panel, [7, 6]);
        expect(list.scrollTop).toBe(top + (lift ? 13 : 0));
        panel.dispose();
      }
    });

    it('a press leaves a pull, its spring and a fold alone', async () => {
      const panel = await panelOn(3, 1);
      const press = () =>
        panel.node.dispatchEvent(new MouseEvent('pointerdown'));
      viewports(panel)[1].scrollTop = end(1);
      wheel(panel, 100);
      press();
      expect(shown(panel).heights).toEqual(['0px', '131px', '25px']);
      // The spring starts 160ms after the pull.
      await jest.advanceTimersByTimeAsync(200);
      press();
      const { heights } = shown(panel);
      expect(Number.parseFloat(heights[2])).toBeLessThan(25);
      await jest.advanceTimersByTimeAsync(300);
      expect(shown(panel)).toMatchObject(only(3, 1));
      wheel(panel, 100);
      wheel(panel, 100);
      await jest.advanceTimersByTimeAsync(100);
      press();
      await jest.advanceTimersByTimeAsync(400);
      expect(shown(panel)).toMatchObject(only(3, 2));
      panel.dispose();
    });

    it('a band click during a fold also stops the coast-out after it', async () => {
      const panel = await panelOn(3, 0);
      viewports(panel)[0].scrollTop = end(1);
      // 30 to 32px steps fold after 7 events; the finger lifts after the fold.
      const steps = Array.from({ length: 31 }, (_, n) => 30 + (n % 3));
      await wheels(panel, steps.slice(0, 20));
      bands(panel)[2].click();
      await wheels(panel, steps.slice(20));
      await jest.advanceTimersByTimeAsync(16);
      const before = { ...only(3, 1), tops: [ROWS, 0, 0] };
      expect(shown(panel)).toEqual(before);
      await wheels(panel, [0, 29, 28, 27]);
      await jest.advanceTimersByTimeAsync(1000);
      expect(shown(panel)).toEqual(before);
      panel.dispose();
    });

    it.each([48, 49])(
      'after second-trace-%d, a hold, a lift and no coast-out, the next movement acts on its first event',
      async n => {
        const hold = recording(`second-trace-${n}`);
        const start = hold.length;
        for (const ms of [5, 50, 100, 400]) {
          for (const dir of [1, -1]) {
            for (const atEnd of [false, true]) {
              const events = then(hold, ms, turned(recording('trace-7'), dir));
              const panel = await panelOn(3, 1);
              const log = replay(panel, events.slice(0, start + 1), at => {
                if (at === start && atEnd) {
                  viewports(panel)[1].scrollTop = end(dir);
                }
              });
              const { was, now } = log[start];
              if (atEnd) {
                expect(now.heights[1 + dir]).toBe('11.5px');
              } else {
                expect(now.tops[1]).toBe(was.tops[1] + dir * 46);
              }
              panel.dispose();
            }
          }
        }
      }
    );

    /** The recordings without their 0 events, each cut where its second movement starts. */
    const NO_LIFTS = recordings.traces.map(({ id, events }) => {
      const steps = events.filter(event => event[1]);
      return { id, events: steps.slice(0, starts(steps, false)[1]) };
    });

    it('ACC-PANEL-414: without lifts, a swipe that has scrolled rows never pulls at the list end, and the next swipe does', async () => {
      for (const { id, events } of NO_LIFTS) {
        const panel = await panelOn(3, 1, false);
        const log = replay(panel, events, at => {
          // Two steps scroll first. The second step of second-trace-18 equals its first
          // one, so it counts as a mouse notch, which could pull.
          if (at === 2) {
            viewports(panel)[1].scrollTop = end(Math.sign(events[0][1]));
          }
        });
        for (const [at, { now }] of log.entries()) {
          expect({ id, at, ...now }).toMatchObject({ id, at, ...only(3, 1) });
        }
        // The next swipe starts at the list end, so it can pull. A first step of 4 px
        // or more would also be a mouse notch.
        const dir = Math.sign(events[0][1]);
        viewports(panel)[1].scrollTop = end(dir);
        const [next] = replay(panel, [[0, dir * 2, 0, 0]]);
        expect(next.now.heights[1 + dir]).toBe('3px');
        panel.dispose();
      }
    }, 60000);

    it('ACC-PANEL-414: without lifts, a swipe from the list end turns one section at most, and then moves nothing', async () => {
      // A drag that goes on for 2 s, so for more than 1 s after its fold.
      const drag = Array.from({ length: 120 }, (_, n) => [
        (n * 1000) / 60,
        30 + (n % 3),
        0,
        0
      ]);
      const turned: string[] = [];
      for (const { id, events } of [
        { id: 'drag', events: drag },
        ...NO_LIFTS
      ]) {
        const dir = Math.sign(events[0][1]);
        const panel = await panelOn(5, 2, false);
        viewports(panel)[2].scrollTop = end(dir);
        const log = replay(panel, events);
        await jest.advanceTimersByTimeAsync(1000);
        const last = shown(panel);
        if (last.open[2 + dir]) {
          turned.push(id);
        }
        expect({ id, ...last }).toMatchObject({
          id,
          ...only(5, last.open[2 + dir] ? 2 + dir : 2)
        });
        for (const { now } of log) {
          // From the end of the fold, every list stays as it is.
          if (!now.open[2]) {
            expect({ id, ...now }).toEqual({ id, ...last });
          }
        }
        panel.dispose();
      }
      expect(turned[0]).toBe('drag');
      expect(turned.length).toBeGreaterThan(60);
    }, 60000);

    it('ACC-PANEL-414: without lifts, mouse notches scroll the rows, then pull and turn one section after another', async () => {
      const panel = await panelOn(5, 1, false);
      viewports(panel)[1].scrollTop = end(1) - 100;
      const notches = (count: number) =>
        replay(
          panel,
          Array.from({ length: count }, (_, n) => [n * 90, 100, 0, 0])
        );
      const log = notches(9);
      expect(log[0].now.tops[1]).toBe(end(1));
      expect(log[1].now.heights).toEqual([
        '0px',
        '131px',
        '25px',
        '0px',
        '0px'
      ]);
      expect(log[2].now.heights).toEqual([
        '0px',
        '108px',
        '48px',
        '0px',
        '0px'
      ]);
      // The fold takes four notches; the next two turn the next section.
      expect(log[7].now.heights).toEqual([
        '0px',
        '0px',
        '131px',
        '25px',
        '0px'
      ]);
      expect(log[8].now.heights).toEqual([
        '0px',
        '0px',
        '108px',
        '48px',
        '0px'
      ]);
      await jest.advanceTimersByTimeAsync(1000);
      expect(shown(panel)).toMatchObject(only(5, 3));
      panel.dispose();
    });

    it('ACC-PANEL-414: without lifts, merged notches do not pull, but the next single one does', async () => {
      const panel = await panelOn(3, 1, false);
      viewports(panel)[1].scrollTop = end(1) - 100;
      const log = replay(panel, [
        [0, 100, 0, 0],
        [100, 200, 0, 0],
        [200, 300, 0, 0],
        [300, 100, 0, 0]
      ]);
      expect(log[0].now.tops[1]).toBe(end(1));
      expect(log[2].now).toMatchObject(only(3, 1));
      expect(log[3].now.heights).toEqual(['0px', '131px', '25px']);
      panel.dispose();
    });

    it('ACC-PANEL-414: the first touchpad swipe after a load cannot scroll rows and then pull; after its lift, the next one can', async () => {
      const panel = await panelOn(3, 1, false);
      const swipe = turned(recording('trace-6'), 1);
      const lift = swipe.findIndex(event => !event[1]);
      const [first, second] = [0, 1].map(() => {
        viewports(panel)[1].scrollTop = MIDDLE;
        return replay(panel, swipe, at => {
          if (at === 2) {
            viewports(panel)[1].scrollTop = end(1);
          }
        });
      });
      for (const { now } of first) {
        expect(now).toMatchObject(only(3, 1));
      }
      expect(second[1].now.tops[1]).toBeGreaterThan(MIDDLE);
      expect(Number.parseFloat(second[2].now.heights[2])).toBeGreaterThan(3);
      expect(second[lift].now.heights[2]).not.toBe('0px');
      panel.dispose();
    });

    it('the reader gets every event: a lift in the settings view, or while the vault is locked, is seen', async () => {
      const swipe = turned(recording('trace-6'), 1);
      for (const hide of [
        (panel: VaultPanel) => {
          (
            panel.node.querySelector(
              'button[title="Vault settings and security"]'
            ) as HTMLElement
          ).click();
        },
        (panel: VaultPanel) => {
          const { _status } = panel as any;
          (panel as any)._status = { ..._status, unlocked: !_status.unlocked };
          (panel as any)._render();
        }
      ]) {
        const panel = await panelOn(3, 1, false);
        hide(panel);
        expect(viewports(panel)).toEqual([]);
        for (const { event } of replay(panel, swipe)) {
          expect(event.defaultPrevented).toBe(false);
        }
        hide(panel);
        harmonica(panel, 222);
        rows(panel, ROWS);
        viewports(panel)[1].scrollTop = MIDDLE;
        // The panel knows the signal, so this swipe scrolls and then pulls.
        const log = replay(panel, swipe, at => {
          if (at === 2) {
            viewports(panel)[1].scrollTop = end(1);
          }
        });
        expect(log[1].now.tops[1]).toBeGreaterThan(MIDDLE);
        expect(Number.parseFloat(log[2].now.heights[2])).toBeGreaterThan(3);
        panel.dispose();
      }
    });

    it.each([
      ['down', 'the same', 1, 1],
      ['down', 'the other', 1, -1],
      ['up', 'the same', -1, -1],
      ['up', 'the other', -1, 1]
    ])(
      'reads no layout after a write when a new movement, after a fold %s and %s way, ends that fold',
      async (_, __, dir, next) => {
        const panel = await panelOn(5, 2);
        viewports(panel)[2].scrollTop = end(dir);
        const frames = watchFrames(panel);
        try {
          // Two events fold and the finger holds still, so the next step after the lift
          // starts a movement.
          wheel(panel, dir * 100);
          wheel(panel, dir * 100);
          await jest.advanceTimersByTimeAsync(60);
          wheel(panel, 0);
          await jest.advanceTimersByTimeAsync(40);
          expect(frames.ran()).toBeGreaterThan(3);
          frames.watch(() => wheel(panel, next * 30));
          // The fold's last frame is drawn: its section is open, and no frame waits.
          expect(shown(panel).open).toEqual(only(5, 2 + dir).open);
          expect(frames.pending.size).toBe(0);
          await jest.advanceTimersByTimeAsync(1000);
          expect(frames.most()).toBe(1);
          expect(frames.pending.size).toBe(0);
          expect(frames.late).toEqual([]);
        } finally {
          frames.restore();
          panel.dispose();
        }
      }
    );
  });

  it('puts each category, the last included, in its own section with a band and a viewport', async () => {
    const panel = await panelWith(fakeApi());
    const sections = Array.from(
      panel.node.querySelectorAll(
        '.jp-PasskeyVaultPanel-list > .jp-PasskeyVaultPanel-section'
      )
    );
    expect(
      sections.map(section => [
        section.querySelector('.jp-PasskeyVaultPanel-sectionLabel')
          ?.textContent,
        Array.from(
          section.querySelectorAll(
            '.jp-PasskeyVaultPanel-viewport .jp-PasskeyVaultPanel-rowName'
          )
        ).map(name => name.textContent)
      ])
    ).toEqual([
      ['home (1)', ['nas/ugos']],
      ['infra (2)', ['github/api', 'gitlab/api']]
    ]);
    // The band is the section's first child; the rows sit inside the viewport.
    for (const section of sections) {
      expect(
        section.firstElementChild?.classList.contains(
          'jp-PasskeyVaultPanel-sectionHeader'
        )
      ).toBe(true);
      expect(
        section.querySelector('.jp-PasskeyVaultPanel-viewport')?.parentElement
      ).toBe(section);
    }
  });

  it('ignores the old collapsed-state key and opens the first category with entries', async () => {
    window.localStorage.setItem(
      '@stellarshenson/jupyterlab-passkey-extension:vault:collapsed',
      '["home"]'
    );
    const panel = await panelWith(fakeApi());
    expect(bands(panel).map(h => h.getAttribute('aria-expanded'))).toEqual([
      'true',
      'false'
    ]);
    // The old key is neither read nor written any more.
    expect(
      window.localStorage.getItem(
        '@stellarshenson/jupyterlab-passkey-extension:vault:collapsed'
      )
    ).toBe('["home"]');
  });

  it('keeps focus in the panel when Lock is pressed from the keyboard', async () => {
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValueOnce(status())
        .mockResolvedValue(status({ unlocked: false, remaining: null }))
    });
    const panel = await panelWith(api);
    lockIcon(panel).focus();
    lockVault(panel);
    await flush();
    await flush();
    // Refresh, not Unlock with passkey: a Space pressed next must not start a prompt.
    expect(document.activeElement).toBe(
      panel.node.querySelector('button[title="Refresh"]')
    );
    panel.dispose();
  });

  it('redraws the body when a vault appears while the panel is open', async () => {
    jest.useFakeTimers();
    try {
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValueOnce(
            status({ initialized: false, unlocked: false, remaining: null })
          )
          .mockResolvedValue(status({ unlocked: false, remaining: null }))
      });
      const panel = new VaultPanel({
        api,
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      expect(text(panel)).toContain('Create vault');
      await jest.advanceTimersByTimeAsync(REFRESH_MS);
      expect(text(panel)).not.toContain('Create vault');
      expect(button(panel, 'Unlock with passkey')).toBeTruthy();
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('advances an age across the poll, with no Refresh click', async () => {
    jest.useFakeTimers();
    try {
      const used = new Date(Date.now() - 30_000).toISOString();
      const api = fakeApi({
        entries: jest.fn().mockResolvedValue([{ ...ENTRIES[0], used }])
      });
      const panel = new VaultPanel({
        api,
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      const line = panel.node.querySelector(
        '.jp-PasskeyVaultPanel-rowLine'
      ) as HTMLElement;
      const age = line.querySelector(
        '.jp-PasskeyVaultPanel-rowAge'
      ) as HTMLElement;
      expect(age.textContent).toBe('now');
      expect(line.classList.contains('jp-mod-recentlyActive')).toBe(true);
      // The clock moves on as in the Galata test; the poll carries the new age.
      jest.setSystemTime(Date.now() + 60_000);
      await jest.advanceTimersByTimeAsync(2 * REFRESH_MS);
      // The same line, redrawn in place: the list was not rebuilt or re-read.
      expect(panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine')).toBe(
        line
      );
      expect(age.textContent).toBe('2m ago');
      expect(line.classList.contains('jp-mod-recentlyActive')).toBe(false);
      expect(api.entries).toHaveBeenCalledTimes(1);
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('keeps the ages advancing while the Add form is open', async () => {
    jest.useFakeTimers();
    try {
      const used = new Date(Date.now() - 30_000).toISOString();
      const api = fakeApi({
        entries: jest.fn().mockResolvedValue([{ ...ENTRIES[0], used }])
      });
      const panel = new VaultPanel({
        api,
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      const age = panel.node.querySelector(
        '.jp-PasskeyVaultPanel-rowAge'
      ) as HTMLElement;
      expect(age.textContent).toBe('now');
      let answer: (v: undefined) => void = () => undefined;
      mockEditEntry.mockReturnValue(
        new Promise<undefined>(resolve => (answer = resolve))
      );
      (
        panel.node.querySelector('button[title="Add an entry"]') as HTMLElement
      ).click();
      jest.setSystemTime(Date.now() + 60_000);
      await jest.advanceTimersByTimeAsync(REFRESH_MS);
      expect(panel.node.getAttribute('aria-busy')).toBe('true');
      expect(age.textContent).toBe('1m ago');
      answer(undefined);
      await jest.advanceTimersByTimeAsync(0);
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('adds an entry through the form', async () => {
    mockEditEntry.mockResolvedValue({
      name: 'new/one',
      username: 'u',
      password: 'p'
    });
    const api = fakeApi();
    const panel = await panelWith(api);
    (
      panel.node.querySelector('button[title="Add an entry"]') as HTMLElement
    ).click();
    await flush();
    expect(api.add).toHaveBeenCalledWith('new/one', {
      username: 'u',
      password: 'p'
    });
  });

  describe('the cog view', () => {
    async function openCog(api = fakeApi(), openSettings = jest.fn()) {
      const panel = await panelWith(api, { openSettings });
      (
        panel.node.querySelector(
          'button[title="Vault settings and security"]'
        ) as HTMLElement
      ).click();
      return panel;
    }

    it('shows short values, with the explanations as tooltips', async () => {
      const panel = await openCog();
      const pair = (label: string) =>
        Array.from(
          panel.node.querySelectorAll('.jp-PasskeyVaultPanel-pair')
        ).find(
          r =>
            r.querySelector('.jp-PasskeyVaultPanel-pairLabel')!.textContent ===
            label
        ) as HTMLElement;
      expect(pair('Key holder').textContent).toBe('Key holdergpg-agent');
      expect(pair('Key holder').title).toBe(
        'gpg-agent - a GnuPG agent of its own'
      );
      expect(pair('Protection').textContent).toBe('Protectionreduced');
      expect(pair('Protection').title).toBe('not kept out of swap');
      const rows = Array.from(
        panel.node.querySelectorAll('.jp-PasskeyVaultPanel-capability')
      ) as HTMLElement[];
      expect(rows.map(r => r.dataset.capability)).toEqual([
        'locked_memory',
        'no_core_dump',
        'locks_on_restart'
      ]);
      // The holder's own expiry and container isolation are detail for `vault status`.
      expect(text(panel)).not.toContain('Expires on its own');
      expect(text(panel)).not.toContain('Isolated from containers');
      expect(rows[0].textContent).toBe('Never in swapno');
      expect(rows[0].title).toBe(
        "the holder's copy of the key can be written to swap"
      );
      // No line of instructions under the rows: the tooltips are the details.
      expect(text(panel)).not.toContain('vault status');
    });

    it('marks each protection present or missing, for its colour', async () => {
      const panel = await openCog();
      const state = (key: string) =>
        (panel.node.querySelector(`[data-capability="${key}"]`) as HTMLElement)
          .dataset.protection;
      expect(state('locked_memory')).toBe('missing');
      expect(state('no_core_dump')).toBe('present');
      // Yes is the safer state for every row: a restart now locks the vault.
      expect(state('locks_on_restart')).toBe('present');
      expect(
        (
          panel.node.querySelector(
            '[data-capability="locks_on_restart"]'
          ) as HTMLElement
        ).textContent
      ).toBe('Locks on server restartyes');
    });

    /** A browser whose passkey requests all succeed; `order` records each call. */
    function browser(order: string[] = []) {
      const get = jest.fn().mockImplementation(async () => {
        order.push('get');
        return {
          rawId: new Uint8Array([0, 1, 2]).buffer,
          getClientExtensionResults: () => ({
            prf: { results: { first: new Uint8Array([9, 9, 9]).buffer } }
          })
        };
      });
      const create = jest.fn().mockImplementation(async () => {
        order.push('create');
        return { rawId: new Uint8Array([9]).buffer };
      });
      Object.defineProperty(navigator, 'credentials', {
        value: { get, create },
        configurable: true
      });
      return { get, create };
    }

    /** A vault whose only passkey belongs to another hostname. */
    const noPasskeyHere = () =>
      fakeApi({
        status: jest.fn().mockResolvedValue(
          status({
            slots: [
              { type: 'recovery' },
              {
                type: 'passkey',
                cred_id: 'AAEC',
                rp_id: 'other.example',
                prf_salt: 'c2FsdA',
                label: 'desktop',
                created: '2026-09-26T10:00:00Z'
              }
            ]
          })
        )
      });

    it('keeps the unused-passkey notification of a refused registration when the vault is changed elsewhere', async () => {
      browser([]);
      mockLaunch.mockResolvedValue({ button: { accept: true } });
      const api = fakeApi({
        addPasskey: jest
          .fn()
          .mockRejectedValue(
            new VaultError(403, 'the passkey did not open the vault')
          )
      });
      const panel = await openCog(api);
      addMethod(panel, 'passkey');
      await flush();
      await flush();
      const refused = [
        'warn',
        expect.stringMatching(
          /^The passkey did not open the vault; delete the unused passkey dated .+ UTC\.$/
        )
      ];
      expect(toasts()).toEqual([refused]);
      expect(lines(panel)).toEqual([]);
      api.status.mockResolvedValue(status({ revision: 'changed-by-an-agent' }));
      await (panel as any)._tick();
      expect(toasts()).toEqual([refused]);
    });

    it('says the passkey may have been added, never unused, when the registration gets no answer and the read after it fails', async () => {
      browser();
      mockLaunch.mockResolvedValue({ button: { accept: true } });
      const gone = new NoAnswer();
      const api = fakeApi({ addPasskey: jest.fn().mockRejectedValue(gone) });
      const panel = await openCog(api);
      api.status.mockRejectedValue(gone);
      addMethod(panel, 'passkey');
      await flush();
      await flush();
      await flush();
      // The failed read is the panel's line; the action's outcome is a notification.
      expect(lines(panel)).toEqual([LOST]);
      expect(toasts()).toEqual([['error', sentence(MAYBE_ADDED)]]);
    });

    it('reports a dismissed create prompt in amber, and keeps that notification once the passkeys change', async () => {
      const { create } = browser();
      create.mockRejectedValue(new DOMException('x', 'NotAllowedError'));
      mockLaunch.mockResolvedValue({ button: { accept: true } });
      const api = fakeApi();
      const panel = await openCog(api);
      addMethod(panel, 'passkey');
      await flush();
      await flush();
      const dismissed = [
        'warn',
        'The passkey request was cancelled or not allowed.'
      ];
      expect(toasts()).toEqual([dismissed]);
      expect(lines(panel)).toEqual([]);
      // Registered from the CLI in another tab: the cog's list shows the passkey.
      api.status.mockResolvedValue(
        status({
          slots: [
            ...status().slots,
            {
              type: 'passkey',
              cred_id: 'BBBB',
              rp_id: HOST,
              prf_salt: 'c2FsdA',
              label: 'cli',
              created: '2026-09-27T08:00:00Z'
            }
          ]
        })
      );
      await (panel as any)._tick();
      expect(toasts()).toEqual([dismissed]);
    });

    it('says a recovery change whose answer was lost is not confirmed, though the server answers again', async () => {
      fakePasskey();
      mockAskSecret.mockResolvedValue({ accepted: true, value: 'new words' });
      const api = fakeApi({
        replaceRecovery: jest.fn().mockRejectedValue(new NoAnswer())
      });
      const panel = await openCog(api);
      button(panel, 'Change').click();
      await flush();
      await flush();
      await flush();
      expect(lines(panel)).toEqual([]);
      expect(toasts()).toEqual([
        [
          'error',
          'Recovery change not confirmed - retry when the server answers.'
        ]
      ]);
    });

    it('says an unconfirmed passkey add, which stopped before the browser made a passkey, is not confirmed and can be done again', async () => {
      const { create } = browser();
      mockAskSecret.mockResolvedValue({
        accepted: true,
        value: 'recovery words'
      });
      const api = noPasskeyHere();
      api.challenge.mockRejectedValue(new NoAnswer());
      const panel = await openCog(api);
      api.status.mockRejectedValue(new NoAnswer());
      addMethod(panel, 'passkey');
      for (let i = 0; i < 6; i++) {
        await flush();
      }
      expect(create).not.toHaveBeenCalled();
      expect(lines(panel)).toEqual([LOST]);
      expect(toasts()).toEqual([
        ['error', 'Passkey add not confirmed - retry when the server answers.']
      ]);
    });

    it('registers a passkey with an existing passkey as the proof', async () => {
      const order: string[] = [];
      browser(order);
      mockLaunch.mockImplementation(async (dialog: any) => {
        order.push(dialog.options.title);
        return { button: { accept: true } };
      });
      const api = fakeApi();
      const panel = await openCog(api);
      addMethod(panel, 'passkey');
      // Once the kind is chosen the proof request is the first step, before any
      // other dialog, and the line says the browser's sign-in is that proof, not the
      // new passkey.
      await Promise.resolve();
      await Promise.resolve();
      expect(order).toEqual(['get']);
      expect(text(panel)).toContain(
        'First confirm with a passkey you already have'
      );
      await flush();
      await flush();
      // The naming dialog gives the browser the fresh click it needs to create the
      // passkey.
      expect(order).toEqual([
        'get',
        'Name the new passkey',
        'create',
        'Confirm the new passkey',
        'get'
      ]);
      expect(mockAskSecret).not.toHaveBeenCalled();
      expect(api.addPasskey.mock.calls[0][1]).toEqual({
        cred_id: 'AAEC',
        prf: 'CQkJ'
      });
      expect(lines(panel)).toEqual([]);
      expect(successes()).toEqual(['Passkey added']);
    });

    it('registers with the recovery passphrase on a hostname with no passkey, asked before the browser creates one', async () => {
      const order: string[] = [];
      browser(order);
      mockLaunch.mockImplementation(async (dialog: any) => {
        order.push(dialog.options.title);
        return { button: { accept: true } };
      });
      mockAskSecret.mockImplementation(async () => {
        order.push('passphrase');
        return { accepted: true, value: 'recovery words' };
      });
      const api = noPasskeyHere();
      const panel = await openCog(api);
      addMethod(panel, 'passkey');
      await flush();
      await flush();
      expect(order).toEqual([
        'passphrase',
        'Name the new passkey',
        'create',
        'Confirm the new passkey',
        'get'
      ]);
      expect(mockAskSecret).toHaveBeenCalledWith(
        'Enter the current recovery passphrase',
        1,
        'Add passkey',
        undefined,
        undefined
      );
      expect(api.addPasskey.mock.calls[0][1]).toEqual({
        current: 'recovery words'
      });
      mockAskSecret.mockReset();
    });

    it('falls back to the recovery passphrase when the passkey for this host does not answer', async () => {
      // A second machine: the hostname's passkey sits on another device.
      const order: string[] = [];
      const { get, create } = browser(order);
      get.mockImplementationOnce(async () => {
        order.push('get');
        throw new DOMException('x', 'NotAllowedError');
      });
      // The line about the passkey proof is over once the proof is in.
      let lineAtCreate: string | null | undefined;
      create.mockImplementationOnce(async () => {
        order.push('create');
        lineAtCreate = panel.node.querySelector(
          '.jp-PasskeyVaultPanel-message'
        )?.textContent;
        return { rawId: new Uint8Array([9]).buffer };
      });
      answerDialogs({
        'Name the new passkey': true,
        'Confirm the new passkey': true
      });
      mockAskSecret.mockImplementation(async (prompt: string) => {
        order.push(prompt);
        return { accepted: true, value: 'recovery words' };
      });
      const api = fakeApi();
      const panel = await openCog(api);
      addMethod(panel, 'passkey');
      await flush();
      await flush();
      expect(order).toEqual([
        'get',
        'No passkey answered - enter the current recovery passphrase instead',
        'create',
        'get'
      ]);
      expect(lineAtCreate).toBeUndefined();
      expect(api.addPasskey.mock.calls[0][1]).toEqual({
        current: 'recovery words'
      });
      mockAskSecret.mockReset();
    });

    it('creates nothing when the proof is not given', async () => {
      // Cancelled at the passphrase dialog, or at the dialog after the passkey proof.
      for (const [api, cancel] of [
        [
          noPasskeyHere(),
          () =>
            mockAskSecret.mockResolvedValue({ accepted: false, value: null })
        ],
        [fakeApi(), () => answerDialogs({})]
      ] as const) {
        const { create } = browser();
        cancel();
        const panel = await openCog(api);
        addMethod(panel, 'passkey');
        await flush();
        await flush();
        expect(create).not.toHaveBeenCalled();
        expect(api.addPasskey).not.toHaveBeenCalled();
        expect(panel.node.querySelector('.jp-PasskeyVaultPanel-message')).toBe(
          null
        );
        panel.dispose();
      }
    });

    it.each([
      // The passkey's own failure, before any passphrase.
      ['a passkey error', 'AbortError'],
      // A dismissed passkey, then the recovery passphrase, whose check gets no answer.
      ['a proof check with no answer', 'NotAllowedError']
    ])(
      'leaves no hint in the panel after a proof that fails with %s',
      async (_cause, getError) => {
        const { get, create } = browser();
        get.mockRejectedValueOnce(new DOMException('x', getError));
        mockAskSecret.mockResolvedValue({
          accepted: true,
          value: 'recovery words'
        });
        const api = fakeApi({
          checkRecovery: jest.fn().mockRejectedValue(new NoAnswer())
        });
        const panel = await openCog(api);
        addMethod(panel, 'passkey');
        await flush();
        await flush();
        expect(create).not.toHaveBeenCalled();
        expect(lines(panel)).toEqual([]);
        expect(toasts().map(([kind]) => kind)).toEqual(['error']);
        mockAskSecret.mockReset();
      }
    );

    it('names the passkey in its own dialog, then confirms it in a dialog with no field', async () => {
      browser();
      const bodies: Record<string, any> = {};
      mockLaunch.mockImplementation(async (dialog: any) => {
        const { title, body } = dialog.options;
        bodies[title] = body;
        if (title === 'Name the new passkey') {
          body.input.value = ' Work laptop ';
        }
        return { button: { accept: true } };
      });
      const api = fakeApi();
      const panel = await openCog(api);
      addMethod(panel, 'passkey');
      await flush();
      await flush();
      // The naming dialog says what comes next and holds the only field.
      const naming = bodies['Name the new passkey'].node as HTMLElement;
      expect(naming.textContent).toContain(
        'Passkey accepted - your browser creates the new passkey next'
      );
      expect(naming.querySelectorAll('input')).toHaveLength(1);
      // The confirm dialog is text: the name chosen, and nothing to type.
      expect(bodies['Confirm the new passkey']).toBe(
        'Passkey "Work laptop" created - confirm it to derive the vault key'
      );
      expect(api.addPasskey.mock.calls[0][0].label).toBe('Work laptop');
    });

    it('creates no passkey when the naming dialog is cancelled', async () => {
      const { create } = browser();
      answerDialogs({});
      const api = fakeApi();
      const panel = await openCog(api);
      addMethod(panel, 'passkey');
      await flush();
      await flush();
      expect(create).not.toHaveBeenCalled();
      expect(api.addPasskey).not.toHaveBeenCalled();
      expect(lines(panel)).toEqual([]);
    });

    it('says the created passkey is unused when the registration is cancelled at the confirm step', async () => {
      browser();
      answerDialogs({ 'Name the new passkey': true });
      const api = fakeApi();
      const panel = await openCog(api);
      addMethod(panel, 'passkey');
      await flush();
      await flush();
      expect(api.addPasskey).not.toHaveBeenCalled();
      expect(lines(panel)).toEqual([]);
      expect(toasts()).toEqual([
        [
          'warn',
          expect.stringMatching(
            /^Adding the passkey was cancelled; delete the unused passkey dated .+ UTC\.$/
          )
        ]
      ]);
    });

    it('says a refused proof left the created passkey unused', async () => {
      browser();
      answerDialogs({
        'Name the new passkey': true,
        'Confirm the new passkey': true
      });
      mockAskSecret.mockResolvedValue({ accepted: true, value: 'wrong' });
      const api = noPasskeyHere();
      api.addPasskey = jest
        .fn()
        .mockRejectedValue(new VaultError(403, 'wrong recovery passphrase'));
      const panel = await openCog(api);
      addMethod(panel, 'passkey');
      await flush();
      await flush();
      expect(toasts()).toEqual([
        [
          'warn',
          expect.stringMatching(
            /^Wrong recovery passphrase; delete the unused passkey dated \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC\.$/
          )
        ]
      ]);
    });

    it('keeps the unused passkey in the notification when the reason is too long for both', async () => {
      browser();
      answerDialogs({
        'Name the new passkey': true,
        'Confirm the new passkey': true
      });
      mockAskSecret.mockResolvedValue({ accepted: true, value: 'words' });
      const api = noPasskeyHere();
      api.addPasskey = jest
        .fn()
        .mockRejectedValue(new VaultError(403, TOO_MANY_CODES));
      const panel = await openCog(api);
      addMethod(panel, 'passkey');
      await flush();
      await flush();
      // toasts() also holds it to 140 characters.
      expect(toasts()).toEqual([
        [
          'warn',
          expect.stringMatching(
            /^Too many wrong codes - .+…; delete the unused passkey dated \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC\.$/
          )
        ]
      ]);
    });

    it("shows the page's own line for an answer that is not the vault's whole, with the unused passkey", async () => {
      browser();
      answerDialogs({
        'Name the new passkey': true,
        'Confirm the new passkey': true
      });
      mockAskSecret.mockResolvedValue({ accepted: true, value: 'words' });
      const forbidden = await notTheVault(403);
      const api = noPasskeyHere();
      api.addPasskey = jest.fn().mockRejectedValue(forbidden);
      const panel = await openCog(api);
      addMethod(panel, 'passkey');
      await flush();
      await flush();
      // The reason as the notification starts it; toasts() holds it to 140 characters.
      const reason = sentence(forbidden.message).slice(0, -1);
      expect(toasts()).toEqual([
        [
          'warn',
          expect.stringMatching(
            new RegExp(
              `^${literally(reason)}; delete the unused passkey dated \\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2} UTC\\.$`
            )
          )
        ]
      ]);
    });

    it('shows its longest line whole in a notification: Password and passkey declined, the ways in, and the unused passkey', async () => {
      noPrfBrowser();
      answerDialogs({
        'Name the new passkey': true,
        'Confirm the new passkey': true,
        'Add password and passkey': 'Decline'
      });
      mockAskSecret.mockResolvedValue({
        accepted: true,
        value: 'recovery words'
      });
      const api = noPasskeyHere();
      const panel = await openCog(api);
      addMethod(panel, 'passkey');
      for (let i = 0; i < 6; i++) {
        await flush();
      }
      expect(api.addPair).not.toHaveBeenCalled();
      const [[kind, line], ...more] = toasts();
      expect(more).toEqual([]);
      expect(kind).toBe('warn');
      // What happened, then the ways in, then the passkey to delete: a retry on the
      // same authenticator would fail again, so none is advised.
      expect(line).toMatch(
        /^No PRF - passkey not added; use another passkey or Password and authenticator app; delete the unused passkey dated \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC\.$/
      );
      expect(lines(panel)).toEqual([]);
    });

    describe('a wrong recovery passphrase', () => {
      const PROMPT = 'Enter the current recovery passphrase';
      const WRONG = new VaultError(403, 'wrong recovery passphrase');
      const MFA = 'Add password and authenticator app';

      /** Each proof dialog answers with the next of `typed`, null for Cancel. */
      function answerProof(...typed: (string | null)[]): void {
        mockAskSecret.mockImplementation(async (prompt: string) => {
          if (prompt !== PROMPT) {
            return { accepted: true, value: 'a new secret of some length' };
          }
          const value = typed.shift() ?? null;
          return { accepted: value !== null, value };
        });
      }

      /** Title and line of every proof dialog opened so far. */
      const proofDialogs = () =>
        mockAskSecret.mock.calls
          .filter(call => call[0] === PROMPT)
          .map(call => [call[2], call[4]]);

      async function settle(): Promise<void> {
        for (let i = 0; i < 6; i++) {
          await flush();
        }
      }

      afterEach(() => mockAskSecret.mockReset());

      it.each<[string, (panel: VaultPanel) => void, string, number]>([
        ['Add passkey', panel => addMethod(panel, 'passkey'), 'addPasskey', 1],
        [MFA, panel => addMethod(panel, 'mfa'), 'addMfa', 0],
        [
          'Change recovery passphrase',
          panel => button(panel, 'Change').click(),
          'replaceRecovery',
          0
        ],
        [
          'Rotate data key',
          panel => button(panel, 'Rotate data key').click(),
          'rotate',
          0
        ]
      ])(
        '%s opens the same dialog with the line and goes on only with the right one',
        async (title, start, finalRequest, creates) => {
          const { get, create } = browser();
          answerDialogs(
            {
              'Name the new passkey': true,
              'Confirm the new passkey': true,
              [MFA]: true
            },
            '123456'
          );
          const api = noPasskeyHere();
          api.checkRecovery.mockRejectedValue(WRONG);
          const panel = await openCog(api);

          // Wrong, then Cancel: nothing past the proof ran, and no line is left.
          answerProof('wrong', null);
          start(panel);
          await settle();
          expect(proofDialogs()).toEqual([
            [title, undefined],
            [title, 'Wrong recovery passphrase']
          ]);
          expect(create).not.toHaveBeenCalled();
          expect(get).not.toHaveBeenCalled();
          expect(mockLaunch).not.toHaveBeenCalled();
          expect(api[finalRequest]).not.toHaveBeenCalled();
          expect(lines(panel)).toEqual([]);

          // Wrong, then right: the final request carries the right one.
          mockAskSecret.mockClear();
          api.checkRecovery
            .mockReset()
            .mockRejectedValueOnce(WRONG)
            .mockResolvedValue(undefined);
          answerProof('wrong', 'right');
          start(panel);
          await settle();
          expect(api.checkRecovery.mock.calls).toEqual([['wrong'], ['right']]);
          expect(create).toHaveBeenCalledTimes(creates);
          expect(api[finalRequest]).toHaveBeenCalledTimes(1);
          expect(api[finalRequest].mock.lastCall).toContainEqual({
            current: 'right'
          });
        }
      );

      it('gets its line on an authenticator with no PRF, whose flow never reaches a final request', async () => {
        const { get, create } = browser();
        get.mockResolvedValue({
          rawId: new Uint8Array([9]).buffer,
          getClientExtensionResults: () => ({})
        });
        const api = noPasskeyHere();
        api.checkRecovery.mockRejectedValue(WRONG);
        const panel = await openCog(api);
        answerProof('wrong', null);
        addMethod(panel, 'passkey');
        await settle();
        expect(proofDialogs()[1]).toEqual([
          'Add passkey',
          'Wrong recovery passphrase'
        ]);
        expect(create).not.toHaveBeenCalled();
      });

      it('stops on any other failure of the check, with its line and no second dialog', async () => {
        const { create } = browser();
        const api = noPasskeyHere();
        api.checkRecovery.mockRejectedValue(
          new VaultError(500, 'vault proof-check failed: disk')
        );
        const panel = await openCog(api);
        answerProof('right');
        addMethod(panel, 'passkey');
        await settle();
        expect(proofDialogs()).toHaveLength(1);
        expect(create).not.toHaveBeenCalled();
        expect(lines(panel)).toEqual([]);
        expect(toasts()).toEqual([
          ['error', 'Vault proof-check failed: disk.']
        ]);
      });
    });

    it('lists passkeys and removes one in two steps', async () => {
      const api = fakeApi();
      const panel = await openCog(api);
      expect(text(panel)).toContain('Passkey');
      expect(text(panel)).not.toContain('laptop');
      // To the minute, so two passkeys added the same day differ.
      expect(text(panel)).toContain('Added 2026-09-26 10:00 UTC');
      const now = jest.spyOn(Date, 'now').mockReturnValue(1000);
      button(panel, 'Remove').click();
      now.mockReturnValue(1000 + ARM_DELAY_MS);
      button(panel, 'Confirm').click();
      now.mockRestore();
      await flush();
      expect(api.removePasskey).toHaveBeenCalledWith('AAEC');
      expect(button(panel, 'Add unlock method')).toBeTruthy();
    });

    it('prevents the repeats of a held Enter on Remove and on Confirm', async () => {
      const api = fakeApi();
      const panel = await openCog(api);
      // The browser clicks a button at each keydown of Enter that is not prevented.
      const enter = (label: string, repeat: boolean) =>
        button(panel, label).dispatchEvent(
          new KeyboardEvent('keydown', {
            key: 'Enter',
            repeat,
            cancelable: true
          })
        );
      expect(enter('Remove', false)).toBe(true);
      expect(enter('Remove', true)).toBe(false);
      // The armed button is a new one: the redraw replaced the first.
      button(panel, 'Remove').click();
      expect(enter('Confirm', true)).toBe(false);
      expect(enter('Confirm', false)).toBe(true);
      panel.dispose();
    });

    it('lapses an armed Remove 5 s after arming, and never acts from the lapse', async () => {
      jest.useFakeTimers();
      try {
        const api = fakeApi();
        const panel = await openCog(api);
        button(panel, 'Remove').click();
        expect(button(panel, 'Confirm')).toBeTruthy();
        // One millisecond short of the lapse the arm still stands.
        await jest.advanceTimersByTimeAsync(4999);
        expect(button(panel, 'Confirm')).toBeTruthy();
        // Past 5 s the button reads its normal label again, and nothing ran.
        await jest.advanceTimersByTimeAsync(2);
        expect(button(panel, 'Remove').classList).not.toContain(
          'jp-mod-confirm'
        );
        expect(api.removePasskey).not.toHaveBeenCalled();
        // Armed again, a confirming click after ARM_DELAY_MS runs the action.
        button(panel, 'Remove').click();
        await jest.advanceTimersByTimeAsync(ARM_DELAY_MS + 100);
        button(panel, 'Confirm').click();
        await jest.advanceTimersByTimeAsync(0);
        expect(api.removePasskey).toHaveBeenCalledWith('AAEC');
        panel.dispose();
      } finally {
        jest.useRealTimers();
      }
    });

    it('lists every unlock method in one section, each with its one action', async () => {
      const api = fakeApi({
        status: jest.fn().mockResolvedValue(
          status({
            slots: [
              { type: 'recovery' },
              {
                type: 'passkey',
                cred_id: 'AAEC',
                rp_id: 'other.example.com',
                prf_salt: 'c2FsdA',
                label: 'laptop',
                created: '2026-09-26T10:00:00Z'
              },
              { type: 'password', created: '2026-10-02T10:00:00Z' }
            ],
            authenticator: { created: '2026-10-02T10:00:00Z' }
          })
        )
      });
      const panel = await openCog(api);
      const rows = Array.from(
        panel.node.querySelectorAll<HTMLElement>('[data-method]')
      );
      expect(rows.map(row => [row.dataset.method, row.textContent])).toEqual([
        [
          'passkey',
          'PasskeyAdded 2026-09-26 10:00 UTC on other.example.comRemove'
        ],
        [
          'mfa',
          'Password and authenticator appAdded 2026-10-02 10:00 UTCRemove'
        ],
        ['recovery', 'Recovery passphraseChange']
      ]);
      // The recovery passphrase is changed, never removed; its button says which.
      expect(button(panel, 'Change').getAttribute('aria-label')).toBe(
        'Change recovery passphrase'
      );
      expect(
        Array.from(
          panel.node.querySelectorAll('.jp-PasskeyVaultPanel-sectionHeader')
        ).map(header => header.textContent)
      ).toEqual(['Security', 'Unlock methods', 'Data key', 'Settings']);
    });

    it('keeps a refused recovery change when the vault is changed elsewhere', async () => {
      fakePasskey();
      mockAskSecret.mockResolvedValue({ accepted: true, value: 'new words' });
      const api = fakeApi({
        replaceRecovery: jest
          .fn()
          .mockRejectedValue(
            new VaultError(403, 'the passkey did not open the vault')
          )
      });
      const panel = await openCog(api);
      button(panel, 'Change').click();
      await flush();
      await flush();
      await flush();
      const refused = ['error', 'The passkey did not open the vault.'];
      expect(toasts()).toEqual([refused]);
      // An agent edits an entry: nothing else would show the change was refused.
      api.status.mockResolvedValue(status({ revision: 'changed-by-an-agent' }));
      await (panel as any)._tick();
      expect(toasts()).toEqual([refused]);
      expect(lines(panel)).toEqual([]);
    });

    it('names the recovery change it could not confirm while the server is gone', async () => {
      fakePasskey();
      mockAskSecret.mockResolvedValue({ accepted: true, value: 'new words' });
      const gone = new NoAnswer();
      const api = fakeApi({
        replaceRecovery: jest.fn().mockRejectedValue(gone)
      });
      const panel = await openCog(api);
      api.status.mockRejectedValue(gone);
      button(panel, 'Change').click();
      await flush();
      await flush();
      await flush();
      expect(lines(panel)).toEqual([LOST]);
      expect(toasts()).toEqual([
        [
          'error',
          'Recovery change not confirmed - retry when the server answers.'
        ]
      ]);
    });

    it('asks for the recovery passphrase when the proof passkey gives no PRF', async () => {
      Object.defineProperty(navigator, 'credentials', {
        value: {
          get: jest.fn().mockResolvedValue({
            rawId: new Uint8Array([0, 1, 2]).buffer,
            getClientExtensionResults: () => ({})
          }),
          create: jest.fn()
        },
        configurable: true
      });
      mockAskSecret
        .mockResolvedValueOnce({ accepted: true, value: 'current words' })
        .mockResolvedValueOnce({ accepted: true, value: 'new words' });
      const api = fakeApi();
      const panel = await openCog(api);
      button(panel, 'Change').click();
      await flush();
      await flush();
      await flush();
      expect(mockAskSecret.mock.calls[0][0]).toBe(
        'This passkey cannot unlock the vault - enter the current recovery passphrase instead'
      );
      expect(api.replaceRecovery).toHaveBeenCalledWith('new words', {
        current: 'current words'
      });
    });

    it('leaves the settings view when the panel is hidden', async () => {
      const panel = await openCog();
      const cog = panel.node.querySelector(
        'button[title="Vault settings and security"]'
      ) as HTMLElement;
      expect(cog.classList.contains('jp-mod-active')).toBe(true);
      expect(text(panel)).toContain('Add unlock method');
      MessageLoop.sendMessage(panel, Widget.Msg.BeforeHide);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await flush();
      // Shown again, the panel is in its main view: the entries, the cog not pressed.
      expect(cog.classList.contains('jp-mod-active')).toBe(false);
      expect(text(panel)).not.toContain('Add unlock method');
      expect(text(panel)).toContain('github/api');
      MessageLoop.sendMessage(panel, Widget.Msg.BeforeHide);
    });

    it('keeps every header button in place in the cog view, disabling + and Filter', async () => {
      const panel = await openCog(fakeApi());
      const button = (title: string) =>
        panel.node.querySelector(
          `button[title="${title}"]`
        ) as HTMLButtonElement;
      const titles = [
        'Add an entry',
        'Open authentication',
        'Lock the vault',
        'Filter entries',
        'Refresh',
        'Vault settings and security'
      ];
      for (const title of titles) {
        expect(button(title).style.display).toBe('');
        expect(button(title).style.visibility).toBe('');
      }
      expect(button('Add an entry').disabled).toBe(true);
      expect(button('Open authentication').disabled).toBe(false);
      expect(button('Filter entries').disabled).toBe(true);
      expect(button('Lock the vault').disabled).toBe(false);
      expect(button('Refresh').disabled).toBe(false);
      expect(button('Vault settings and security').disabled).toBe(false);
    });

    it('does not return focus to the disabled + in the cog view', async () => {
      const panel = await openCog(fakeApi());
      const add = panel.node.querySelector(
        'button[title="Add an entry"]'
      ) as HTMLElement;
      (panel as any)._restoreFocus(add.dataset.focusKey);
      const refresh = panel.node.querySelector(
        'button[title="Refresh"]'
      ) as HTMLElement;
      expect(document.activeElement).not.toBe(add);
      expect(document.activeElement).toBe(refresh);
    });

    it('keeps every header button in place and disables the locked ones', async () => {
      const panel = await panelWith(
        fakeApi({
          status: jest
            .fn()
            .mockResolvedValue(status({ unlocked: false, remaining: null }))
        })
      );
      const button = (title: string) =>
        panel.node.querySelector(
          `button[title="${title}"]`
        ) as HTMLButtonElement;
      const titles = [
        'Add an entry',
        'Open authentication',
        'Lock the vault',
        'Filter entries',
        'Refresh',
        'Vault settings and security'
      ];
      for (const title of titles) {
        expect(button(title).style.display).toBe('');
        expect(button(title).style.visibility).toBe('');
      }
      expect(button('Lock the vault').disabled).toBe(true);
      expect(button('Add an entry').disabled).toBe(true);
      expect(button('Open authentication').disabled).toBe(false);
      expect(button('Filter entries').disabled).toBe(true);
      expect(button('Refresh').disabled).toBe(false);
      expect(button('Vault settings and security').disabled).toBe(false);
    });

    it('redraws the settings view when a restart changed the key holder, its notice or the file', async () => {
      const api = fakeApi();
      const panel = await openCog(api);
      const holderRow = () =>
        Array.from(
          panel.node.querySelectorAll('.jp-PasskeyVaultPanel-pair')
        ).find(
          r =>
            r.querySelector('.jp-PasskeyVaultPanel-pairLabel')!.textContent ===
            'Key holder'
        ) as HTMLElement;
      expect(holderRow().textContent).toBe('Key holdergpg-agent');
      // Restarted with another holder.
      const memory = status();
      memory.holder = { ...memory.holder, name: 'memory/memfd_secret' };
      api.status.mockResolvedValue(memory);
      await (panel as any)._tick();
      expect(holderRow().textContent).toBe('Key holdermemory');
      // The same holder, measured with one more protection: its row follows.
      const locked = status();
      locked.holder = {
        ...memory.holder,
        capabilities: { ...memory.holder.capabilities, locked_memory: true }
      };
      api.status.mockResolvedValue(locked);
      await (panel as any)._tick();
      expect(
        (
          panel.node.querySelector(
            '[data-capability="locked_memory"]'
          ) as HTMLElement
        ).dataset.protection
      ).toBe('present');
      // The same holder, now reached by falling back: its notice appears.
      const fallback = status();
      fallback.holder = {
        ...locked.holder,
        notice: 'gpg-agent could not be used'
      };
      api.status.mockResolvedValue(fallback);
      await (panel as any)._tick();
      expect(holderRow().title).toContain('gpg-agent could not be used');
      // The same holder, with the vault file moved.
      const moved = status();
      moved.holder = fallback.holder;
      moved.path = '~/vaults/moved.json';
      api.status.mockResolvedValue(moved);
      await (panel as any)._tick();
      expect(text(panel)).toContain('~/vaults/moved.json');
    });

    it('changes the recovery passphrase with a passkey as the proof', async () => {
      const get = fakePasskey();
      // The proof line is over once the proof is in: gone when the new one is asked.
      let lineAtAsk: string | null | undefined;
      mockAskSecret.mockImplementation(async () => {
        lineAtAsk = panel.node.querySelector(
          '.jp-PasskeyVaultPanel-message'
        )?.textContent;
        return { accepted: true, value: 'new words' };
      });
      const api = fakeApi();
      const panel = await openCog(api);
      button(panel, 'Change').click();
      // The passkey request runs from the click, before any dialog.
      expect(get).toHaveBeenCalled();
      expect(mockAskSecret).not.toHaveBeenCalled();
      await flush();
      await flush();
      expect(mockAskSecret).toHaveBeenCalledWith(
        expect.any(String),
        2,
        'Change recovery passphrase'
      );
      expect(api.replaceRecovery).toHaveBeenCalledWith('new words', {
        cred_id: 'AAEC',
        prf: 'CQkJ'
      });
      expect(lineAtAsk).toBeUndefined();
      expect(lines(panel)).toEqual([]);
      expect(successes()).toEqual(['Recovery passphrase changed']);
      mockAskSecret.mockReset();
    });

    it("removes a success notification's centre row once its toast closes", async () => {
      fakePasskey();
      mockAskSecret.mockResolvedValue({ accepted: true, value: 'new words' });
      mockEmit.mockReturnValueOnce('success-1');
      const panel = await openCog(fakeApi());
      button(panel, 'Change').click();
      await flush();
      await flush();
      expect(successes()).toEqual(['Recovery passphrase changed']);
      // JupyterLab shows the toast as an element with the notification's id, and keeps
      // the row in the centre once the toast closes.
      const toast = document.createElement('div');
      toast.id = 'success-1';
      document.body.append(toast);
      await flush();
      // Only this toast: the timer of an earlier test's toast can end now.
      expect(mockDismiss).not.toHaveBeenCalledWith('success-1');
      toast.remove();
      await flush();
      expect(mockDismiss).toHaveBeenCalledWith('success-1');
      mockAskSecret.mockReset();
    });

    it('changes nothing when the prompt hands back no new passphrase', async () => {
      fakePasskey();
      // askSecret hands back no value when the field is left empty or the dialog is
      // cancelled.
      mockAskSecret.mockResolvedValue({ accepted: true, value: null });
      const api = fakeApi();
      const panel = await openCog(api);
      button(panel, 'Change').click();
      await flush();
      await flush();
      expect(api.replaceRecovery).not.toHaveBeenCalled();
      expect(text(panel)).not.toContain('Recovery passphrase changed');
      expect(successes()).toEqual([]);
      mockAskSecret.mockReset();
    });

    it('changes the recovery passphrase with the current one when the passkey does not answer', async () => {
      const get = fakePasskey();
      get.mockRejectedValueOnce(new DOMException('x', 'NotAllowedError'));
      mockAskSecret
        .mockResolvedValueOnce({ accepted: true, value: 'old words' })
        .mockResolvedValue({ accepted: true, value: 'new words' });
      const api = fakeApi();
      const panel = await openCog(api);
      button(panel, 'Change').click();
      await flush();
      await flush();
      expect(mockAskSecret.mock.calls[0][0]).toBe(
        'No passkey answered - enter the current recovery passphrase instead'
      );
      expect(api.replaceRecovery).toHaveBeenCalledWith('new words', {
        current: 'old words'
      });
      mockAskSecret.mockReset();
    });

    it('asks for the current passphrase as the proof when no passkey matches this host', async () => {
      mockAskSecret
        .mockResolvedValueOnce({ accepted: true, value: 'old words' })
        .mockResolvedValue({ accepted: true, value: 'new words' });
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValue(status({ slots: [{ type: 'recovery' }] }))
      });
      const panel = await openCog(api);
      button(panel, 'Change').click();
      await flush();
      await flush();
      expect(mockAskSecret.mock.calls[0]).toEqual([
        'Enter the current recovery passphrase',
        1,
        'Change recovery passphrase',
        undefined,
        undefined
      ]);
      expect(api.replaceRecovery).toHaveBeenCalledWith('new words', {
        current: 'old words'
      });
    });

    it('offers the authenticator code for a recovery change on an unlocked vault', async () => {
      mockAskSecret.mockResolvedValue({ accepted: true, value: 'new words' });
      answerDialogs({ 'Change recovery passphrase': true }, '123456');
      const api = fakeApi({
        status: jest.fn().mockResolvedValue(
          status({
            slots: [{ type: 'recovery' }],
            authenticator: { created: '2026-10-02T10:00:00Z' }
          })
        )
      });
      const panel = await openCog(api);
      button(panel, 'Change').click();
      await flush();
      await flush();
      expect(mockLaunch.mock.calls[0][0].options.body.node.textContent).toBe(
        'Enter a code of the authenticator app'
      );
      expect(api.replaceRecovery).toHaveBeenCalledWith('new words', {
        code: '123456'
      });
    });

    it('says nothing changed when the recovery dialog is cancelled', async () => {
      fakePasskey();
      mockAskSecret.mockResolvedValue({ accepted: false, value: null });
      const api = fakeApi();
      const panel = await openCog(api);
      button(panel, 'Change').click();
      await flush();
      await flush();
      expect(api.replaceRecovery).not.toHaveBeenCalled();
      expect(text(panel)).not.toContain('Recovery passphrase changed');
      expect(successes()).toEqual([]);
    });

    it('shows the values in effect read-only, the data key, and opens the Settings Editor', async () => {
      const openSettings = jest.fn();
      const panel = await openCog(fakeApi(), openSettings);
      expect(text(panel)).toContain('Unlock duration4h');
      expect(text(panel)).toContain('Reveal window60s');
      expect(text(panel)).toContain('Shortest unlock password12 characters');
      expect(text(panel)).toContain('Key encryptionArgon2id (1), scrypt (0)');
      expect(text(panel)).toContain('Key rotation365 days');
      // The data key: its creation date, its age, its period and whether it is due.
      expect(text(panel)).toContain('Created2026-10-11 10:00 UTC');
      expect(text(panel)).toContain('Age10 days');
      expect(text(panel)).toContain('Period365 days');
      expect(text(panel)).toContain('Rotation dueno');
      expect(button(panel, 'Rotate data key')).toBeTruthy();
      // Read-only: the server's configuration file holds the policy.
      expect(
        panel.node.querySelectorAll('.jp-PasskeyVaultPanel-section input')
      ).toHaveLength(0);
      expect(text(panel)).toContain(
        'Vault file~/.local/share/jupyterlab-passkey/vault.json'
      );
      // One element per part, so a line breaks after a slash.
      expect(
        Array.from(
          panel.node.querySelectorAll('.jp-PasskeyVaultPanel-pathValue > span')
        ).map(part => part.textContent)
      ).toEqual([
        '~/',
        '.local/',
        'share/',
        'jupyterlab-passkey/',
        'vault.json'
      ]);
      button(panel, 'Open settings').click();
      expect(openSettings).toHaveBeenCalled();
    });

    it('shows the unlock duration the settings choose', async () => {
      const short = await openCog(fakeApi({ unlockSeconds: 30 }));
      expect(text(short)).toContain('Unlock duration30s');
      const five = await openCog(fakeApi({ unlockSeconds: 300 }));
      expect(text(five)).toContain('Unlock duration5m');
    });

    it('names scrypt while an older slot still uses it, and turns a zero rotation period into off', async () => {
      const panel = await openCog(
        fakeApi({
          status: jest.fn().mockResolvedValue(
            status({
              slots: [
                { type: 'recovery', kdf: 'scrypt' },
                {
                  type: 'password',
                  kdf: 'argon2id',
                  created: '2026-10-02T10:00:00Z'
                }
              ],
              settings: {
                unlock_minutes: 240,
                password_min_length: 12,
                reveal_seconds: 60,
                rotate_days: 0
              },
              rotation: {
                created: '2026-10-11T10:00:00Z',
                age_days: 10,
                period_days: 0,
                due: false
              }
            })
          )
        })
      );
      expect(text(panel)).toContain('Key encryptionArgon2id (1), scrypt (1)');
      expect(text(panel)).toContain('Key rotationoff');
    });

    it('says a version-1 vault gets its data key at the next unlock', async () => {
      const panel = await openCog(
        fakeApi({
          status: jest.fn().mockResolvedValue(
            status({
              rotation: {
                created: null,
                age_days: null,
                period_days: 365,
                due: false
              }
            })
          )
        })
      );
      expect(text(panel)).toContain('Createdat the next unlock');
      expect(text(panel)).toContain('Agenone yet');
      expect(text(panel)).toContain('Period365 days');
    });

    it('rotates the data key with the proof the panel asks for, then shows the new date', async () => {
      fakePasskey();
      const api = fakeApi();
      const panel = await openCog(api);
      api.status.mockResolvedValue(
        status({
          rotation: {
            created: '2026-10-21T09:00:00Z',
            age_days: 0,
            period_days: 365,
            due: false
          }
        })
      );
      button(panel, 'Rotate data key').click();
      await flush();
      await flush();
      expect(mockAskSecret).not.toHaveBeenCalled();
      expect(api.rotate).toHaveBeenCalledWith({ cred_id: 'AAEC', prf: 'CQkJ' });
      expect(lines(panel)).toEqual([]);
      expect(successes()).toEqual(['Data key rotated']);
      expect(text(panel)).toContain('Created2026-10-21 09:00 UTC');
    });

    it('rotates with the recovery passphrase when no passkey matches, never a code', async () => {
      mockAskSecret.mockResolvedValue({ accepted: true, value: 'words' });
      answerDialogs({});
      const api = fakeApi({
        status: jest.fn().mockResolvedValue(
          status({
            slots: [{ type: 'recovery' }],
            authenticator: { created: '2026-10-02T10:00:00Z' }
          })
        )
      });
      const panel = await openCog(api);
      button(panel, 'Rotate data key').click();
      await flush();
      await flush();
      // A code holds no key, so the proof chooser offers none for a rotation.
      expect(mockLaunch).not.toHaveBeenCalled();
      expect(mockAskSecret).toHaveBeenCalledWith(
        'Enter the current recovery passphrase',
        1,
        'Rotate data key',
        undefined,
        undefined
      );
      expect(api.rotate).toHaveBeenCalledWith({ current: 'words' });
    });

    it('asks the proof of a rotation and of a recovery change inside the reveal window', async () => {
      mockAskSecret.mockResolvedValue({ accepted: true, value: 'words' });
      answerDialogs({});
      const api = fakeApi({
        proven: true,
        status: jest
          .fn()
          .mockResolvedValue(status({ slots: [{ type: 'recovery' }] }))
      });
      const panel = await openCog(api);
      button(panel, 'Rotate data key').click();
      await flush();
      await flush();
      expect(api.rotate).toHaveBeenCalledWith({ current: 'words' });
      button(panel, 'Change').click();
      await flush();
      await flush();
      expect(api.replaceRecovery).toHaveBeenCalledWith('words', {
        current: 'words'
      });
    });

    it('offers rotation on an unlocked vault, and asks for an unlock when it is due and locked', async () => {
      const locked = status({
        unlocked: false,
        remaining: null,
        rotation: {
          created: '2026-10-11T10:00:00Z',
          age_days: 375,
          period_days: 365,
          due: true
        }
      });
      const panel = await openCog(
        fakeApi({ status: jest.fn().mockResolvedValue(locked) })
      );
      expect(text(panel)).toContain('Rotation dueyes');
      expect(text(panel)).toContain('Unlock the vault to rotate the data key.');
      expect(() => button(panel, 'Rotate data key')).toThrow();
    });

    it('asks for an unlock only to remove an unlock method on a locked vault', async () => {
      const panel = await openCog(
        fakeApi({
          status: jest
            .fn()
            .mockResolvedValue(status({ unlocked: false, remaining: null }))
        })
      );
      expect(text(panel)).toContain(
        'Unlock the vault to remove an unlock method.'
      );
      expect(
        Array.from(panel.node.querySelectorAll('button')).some(
          b => b.textContent === 'Remove'
        )
      ).toBe(false);
      // A proof, not an unlock, is what a new unlock method needs.
      expect(button(panel, 'Add unlock method')).toBeTruthy();
      expect(text(panel)).toContain('Key holder');
    });
  });

  it('leaves an unchanged banner alone', async () => {
    jest.useFakeTimers();
    try {
      const api = fakeApi();
      const panel = new VaultPanel({
        api,
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      api.status.mockRejectedValue(new NoAnswer());
      await jest.advanceTimersByTimeAsync(REFRESH_MS);
      const strip = panel.node.querySelector(
        '.jp-PasskeyVaultPanel-connection'
      ) as HTMLElement;
      expect(strip.textContent).toBe(LOST[1]);
      const words = strip.firstChild;
      // The next read fails the same way: the text is the same node, so a screen
      // reader does not announce it again.
      await jest.advanceTimersByTimeAsync(REFRESH_MS);
      expect(strip.firstChild).toBe(words);
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('reads nothing while an action waits on a dialog', async () => {
    jest.useFakeTimers();
    try {
      // Delete waits on its confirm dialog; the tick in the meantime reads nothing.
      let answer: (v: boolean) => void = () => undefined;
      mockViewEntry.mockResolvedValue('delete');
      mockConfirmDelete.mockReturnValue(
        new Promise<boolean>(resolve => (answer = resolve))
      );
      // The unlock also runs out meanwhile, which alone would read.
      const api = fakeApi({
        status: jest.fn().mockResolvedValue(status({ remaining: 20 }))
      });
      const panel = new VaultPanel({
        api,
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      const row = panel.node.querySelector(
        '.jp-PasskeyVaultPanel-rowLine'
      ) as HTMLElement;
      row.click();
      await jest.advanceTimersByTimeAsync(0);
      const reads = api.status.mock.calls.length;
      await jest.advanceTimersByTimeAsync(2 * REFRESH_MS);
      expect(api.status.mock.calls.length).toBe(reads);
      answer(false);
      await jest.advanceTimersByTimeAsync(0);
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('draws the locked view when the unlock runs out during the final read', async () => {
    jest.useFakeTimers();
    try {
      mockViewEntry.mockResolvedValue('delete');
      mockConfirmDelete.mockResolvedValue(true);
      const api = fakeApi();
      // After the delete: 1 s of unlock left, and the entries take 1.5 s to arrive.
      api.status = jest
        .fn()
        .mockImplementation(async () =>
          status(api.remove.mock.calls.length ? { remaining: 1 } : {})
        );
      api.entries = jest
        .fn()
        .mockImplementation(
          () =>
            new Promise(resolve =>
              setTimeout(
                () => resolve(ENTRIES),
                api.remove.mock.calls.length ? 1500 : 0
              )
            )
        );
      const panel = new VaultPanel({
        api,
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      (
        panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
      ).click();
      await jest.advanceTimersByTimeAsync(2000);
      expect(
        panel.node.querySelector('.jp-PasskeyVaultPanel-stateText')?.textContent
      ).toBe('Locked');
      expect(panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine')).toBe(
        null
      );
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('reads once, not without end, when the countdown ran out and the read fails', async () => {
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValueOnce(status({ remaining: 1 }))
        .mockRejectedValue(new NoAnswer())
    });
    const now = jest.spyOn(Date, 'now').mockReturnValue(1000);
    try {
      const panel = await panelWith(api);
      now.mockReturnValue(1000 + 5000); // past the 1 s left
      await panel.refresh();
      await flush();
      await flush();
      expect(api.status.mock.calls.length).toBeLessThanOrEqual(3);
      expect(text(panel)).toContain(LOST[1]);
      panel.dispose();
    } finally {
      now.mockRestore();
    }
  });

  it('drops the old read failure when the status answers and the unlock ran out before the entries read', async () => {
    const api = fakeApi();
    const panel = await panelWith(api);
    api.status.mockRejectedValueOnce(new NoAnswer());
    await panel.refresh();
    expect(lines(panel)).toEqual([LOST]);
    api.entries.mockRejectedValueOnce(new VaultError(423, 'vault is locked'));
    await panel.refresh();
    expect(lines(panel)).toEqual([]);
    expect(text(panel)).toContain('Locked');
  });

  it('reads the entries again on the next tick after a failed read', async () => {
    jest.useFakeTimers();
    try {
      const api = fakeApi({
        entries: jest
          .fn()
          .mockRejectedValueOnce(new NoAnswer())
          .mockResolvedValue(ENTRIES)
      });
      const panel = new VaultPanel({
        api,
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      expect(text(panel)).toContain('The entries could not be read.');
      await jest.advanceTimersByTimeAsync(REFRESH_MS);
      expect(text(panel)).toContain('github/api');
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('leaves the last entries drawn when a read after them fails', async () => {
    const api = fakeApi();
    const panel = await panelWith(api);
    api.status.mockRejectedValueOnce(new NoAnswer());
    await panel.refresh();
    expect(text(panel)).toContain('github/api');
    expect(lines(panel)).toEqual([LOST]);
    panel.dispose();
  });

  it('says on the next tick that the server stopped answering, and clears it once it answers', async () => {
    jest.useFakeTimers();
    try {
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValueOnce(status())
          .mockRejectedValueOnce(new NoAnswer())
          .mockResolvedValue(status())
      });
      const panel = new VaultPanel({
        api,
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      expect(lines(panel)).toEqual([]);
      await jest.advanceTimersByTimeAsync(REFRESH_MS);
      expect(lines(panel)).toEqual([LOST]);
      // The entries on screen are still the last ones read: a filter that matches
      // none of them says so.
      const filter = openFilter(panel);
      filter.value = 'zzz';
      filter.dispatchEvent(new Event('input'));
      expect(text(panel)).toContain('No entry matches the filter.');
      filter.value = '';
      filter.dispatchEvent(new Event('input'));
      await jest.advanceTimersByTimeAsync(REFRESH_MS);
      expect(lines(panel)).toEqual([]);
      expect(text(panel)).toContain('github/api');
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('re-reads the entries when another client changes them', async () => {
    jest.useFakeTimers();
    try {
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValueOnce(status({ revision: 'r1' }))
          .mockResolvedValue(status({ revision: 'r2' })),
        entries: jest
          .fn()
          .mockResolvedValueOnce(ENTRIES.slice(0, 1))
          .mockResolvedValue(ENTRIES)
      });
      const panel = new VaultPanel({
        api,
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      expect(text(panel)).not.toContain('nas/ugos');
      // The CLI imported entries: the revision moves, the panel reads them.
      await jest.advanceTimersByTimeAsync(REFRESH_MS);
      expect(text(panel)).toContain('nas/ugos');
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('lets the countdown run out while the server does not answer', async () => {
    jest.useFakeTimers();
    try {
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValueOnce(status({ remaining: 20 }))
          .mockRejectedValue(new NoAnswer())
      });
      const panel = new VaultPanel({
        api,
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      expect(text(panel)).toContain('Unlocked');
      await jest.advanceTimersByTimeAsync(REFRESH_MS * 2);
      expect(
        panel.node.querySelector('.jp-PasskeyVaultPanel-stateText')?.textContent
      ).toBe('Locked');
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('offers the passkey unlock once a passkey for this host appears', async () => {
    jest.useFakeTimers();
    try {
      const locked = status({ unlocked: false, remaining: null });
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValueOnce({ ...locked, slots: [{ type: 'recovery' }] })
          .mockResolvedValue(locked)
      });
      const panel = new VaultPanel({
        api,
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      expect(() => button(panel, 'Unlock with passkey')).toThrow();
      // Registered from another tab: the next tick redraws the locked view.
      await jest.advanceTimersByTimeAsync(REFRESH_MS);
      expect(button(panel, 'Unlock with passkey')).toBeTruthy();
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('clears a read error once a later read succeeds', async () => {
    jest.useFakeTimers();
    try {
      const api = fakeApi({
        status: jest
          .fn()
          .mockRejectedValueOnce(new NoAnswer())
          .mockResolvedValue(status())
      });
      const panel = new VaultPanel({
        api,
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      expect(text(panel)).toContain(LOST[1]);
      await jest.advanceTimersByTimeAsync(REFRESH_MS);
      expect(text(panel)).not.toContain(LOST[1]);
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('switches to the locked view when the vault expires while shown', async () => {
    jest.useFakeTimers();
    try {
      const statuses = [status(), status({ unlocked: false, remaining: null })];
      const api = fakeApi({
        status: jest.fn(() =>
          Promise.resolve(statuses.length > 1 ? statuses.shift() : statuses[0])
        )
      });
      const panel = new VaultPanel({
        api,
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      expect(text(panel)).toContain('Unlocked');
      await jest.advanceTimersByTimeAsync(REFRESH_MS);
      expect(text(panel)).toContain('Locked');
      expect(button(panel, 'Unlock with passkey')).toBeTruthy();
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  it('switches to the locked view when the countdown ends, before the next poll', async () => {
    jest.useFakeTimers();
    try {
      const statuses = [
        status({ remaining: 5 }),
        status({ unlocked: false, remaining: null })
      ];
      const api = fakeApi({
        status: jest.fn(() =>
          Promise.resolve(statuses.length > 1 ? statuses.shift() : statuses[0])
        )
      });
      const panel = new VaultPanel({
        api,
        openSettings: jest.fn(),
        host: HOST
      });
      Widget.attach(panel, document.body);
      MessageLoop.sendMessage(panel, Widget.Msg.AfterShow);
      await jest.advanceTimersByTimeAsync(0);
      expect(text(panel)).toContain('Unlocked, 5s left');
      await jest.advanceTimersByTimeAsync(4000);
      expect(api.status).toHaveBeenCalledTimes(1);
      await jest.advanceTimersByTimeAsync(1000);
      expect(text(panel)).toContain('Locked');
      expect(button(panel, 'Unlock with passkey')).toBeTruthy();
      panel.dispose();
    } finally {
      jest.useRealTimers();
    }
  });

  // -- row context menu -----------------------------------------------------

  /** The row of an entry, by its focus key. */
  function rowOf(panel: VaultPanel, name: string): HTMLElement {
    return panel.node.querySelector(
      `[data-focus-key="row:${name}"]`
    ) as HTMLElement;
  }

  /** The context menu the panel built, with its commands and items. */
  const contextMenu = (): any => mockMenus[mockMenus.length - 1];

  /** Open a row's context menu with a right-click at the pointer. */
  function rightClick(row: HTMLElement, x = 40, y = 60): void {
    row.dispatchEvent(
      new MouseEvent('contextmenu', {
        bubbles: true,
        cancelable: true,
        clientX: x,
        clientY: y
      })
    );
  }

  /** Run a row-menu command, as a click on its item does. */
  const choose = (id: string): Promise<any> =>
    contextMenu().commands.execute(id);

  const writeText = jest.fn();
  beforeAll(() => {
    // jsdom ships no clipboard, and a real one would be a global side effect.
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: (...args: any[]) => writeText(...args) },
      configurable: true
    });
  });
  beforeEach(() => {
    mockMenus.length = 0;
    writeText.mockReset();
    writeText.mockResolvedValue(undefined);
  });

  it('opens the row menu on a right-click with Open, Edit, Copy JSON, Delete, and Delete last under a separator', async () => {
    const panel = await panelWith(fakeApi());
    rightClick(rowOf(panel, 'nas/ugos'));
    const menu = contextMenu();
    expect(menu.classes).toContain('jp-PasskeyVaultContextMenu');
    expect(menu.opened).toEqual([{ x: 40, y: 60 }]);
    expect(menu.items.map((item: any) => item.command ?? item.type)).toEqual([
      'passkey-vault:row-open',
      'passkey-vault:row-edit',
      'passkey-vault:row-copy',
      'separator',
      'passkey-vault:row-delete'
    ]);
    expect(
      menu.items
        .filter((item: any) => item.command)
        .map((item: any) => menu.commands.label(item.command))
    ).toEqual(['Open', 'Edit', 'Copy JSON', 'Delete']);
    expect(
      ['open', 'edit', 'copy', 'delete'].map(kind =>
        menu.commands.icon(`passkey-vault:row-${kind}`)
      )
    ).toEqual([folderIcon, editIcon, copyIcon, deleteIcon]);
    expect(menu.commands.className('passkey-vault:row-delete')).toBe(
      'jp-PasskeyVaultContextMenu-danger'
    );
    // The menu stands in for the entry popup, which opens only on a click.
    expect(mockViewEntry).not.toHaveBeenCalled();
  });

  it('opens the same menu from ContextMenu and Shift+F10, at the row bottom edge', async () => {
    const panel = await panelWith(fakeApi());
    const row = rowOf(panel, 'nas/ugos');
    row.getBoundingClientRect = () => ({ left: 5, bottom: 25 }) as DOMRect;
    for (const init of [
      { key: 'ContextMenu' },
      { key: 'F10', shiftKey: true }
    ]) {
      const event = new KeyboardEvent('keydown', {
        bubbles: true,
        cancelable: true,
        ...init
      });
      row.dispatchEvent(event);
      expect(event.defaultPrevented).toBe(true);
    }
    expect(contextMenu().opened).toEqual([
      { x: 5, y: 25 },
      { x: 5, y: 25 }
    ]);
  });

  it('returns focus to the row that opened the menu when the menu closes', async () => {
    const panel = await panelWith(fakeApi());
    const row = rowOf(panel, 'nas/ugos');
    rightClick(row);
    contextMenu().aboutToClose.emit();
    expect(document.activeElement).toBe(row);
  });

  it('marks the row whose menu is open, and moves the mark to the next row opened', async () => {
    const panel = await panelWith(fakeApi());
    const first = rowOf(panel, 'nas/ugos');
    const second = rowOf(panel, 'github/api');
    rightClick(first);
    expect(first.classList.contains('jp-mod-menuTarget')).toBe(true);
    // The menu takes the pointer and the focus; the mark is what paints the row.
    expect(second.classList.contains('jp-mod-menuTarget')).toBe(false);
    rightClick(second);
    expect(second.classList.contains('jp-mod-menuTarget')).toBe(true);
    expect(first.classList.contains('jp-mod-menuTarget')).toBe(false);
    expect(panel.node.querySelectorAll('.jp-mod-menuTarget')).toHaveLength(1);
    contextMenu().close();
    expect(second.classList.contains('jp-mod-menuTarget')).toBe(false);
    expect(panel.node.querySelectorAll('.jp-mod-menuTarget')).toHaveLength(0);
  });

  it('closes the row menu on a redraw', async () => {
    const panel = await panelWith(fakeApi());
    rightClick(rowOf(panel, 'nas/ugos'));
    const menu = contextMenu();
    const closes = menu.closes;
    await panel.refresh();
    expect(menu.closes).toBe(closes + 1);
  });

  it('opens the popup, the edit form and the delete confirmation from the menu', async () => {
    mockViewEntry.mockResolvedValue(null);
    mockEditEntry.mockResolvedValue(null);
    mockConfirmDelete.mockResolvedValue(false);
    const api = fakeApi();
    const panel = await panelWith(api);

    rightClick(rowOf(panel, 'nas/ugos'));
    await choose('passkey-vault:row-open');
    await flush();
    expect(mockViewEntry).toHaveBeenCalledWith(ENTRIES[2], expect.any(Object));

    rightClick(rowOf(panel, 'nas/ugos'));
    await choose('passkey-vault:row-edit');
    await flush();
    expect(mockEditEntry.mock.calls[0][1]).toEqual(ENTRIES[2]);

    rightClick(rowOf(panel, 'nas/ugos'));
    await choose('passkey-vault:row-delete');
    await flush();
    expect(mockConfirmDelete).toHaveBeenCalledWith('nas/ugos');
    // Cancel keeps the entry; a confirmed Delete removes it.
    expect(api.remove).not.toHaveBeenCalled();
    mockConfirmDelete.mockResolvedValue(true);
    rightClick(rowOf(panel, 'nas/ugos'));
    await choose('passkey-vault:row-delete');
    await flush();
    expect(api.remove).toHaveBeenCalledWith('nas/ugos');
  });

  it('copies the whole entry as 2-space JSON from the menu in the reveal window, with the Copied toast', async () => {
    const exported = { ...ENTRIES[2], type: 'login', password: 's3cret-value' };
    const api = fakeApi({
      proven: true,
      exportEntry: jest.fn().mockResolvedValue(exported)
    });
    const panel = await panelWith(api);
    rightClick(rowOf(panel, 'nas/ugos'));
    await choose('passkey-vault:row-copy');
    await flush();
    await flush();
    expect(api.exportEntry).toHaveBeenCalledWith('nas/ugos', undefined);
    expect(writeText).toHaveBeenCalledWith(JSON.stringify(exported, null, 2));
    expect(successes()).toEqual(['Copied nas/ugos']);
  });

  it('raises the recovery notification, not a Copied toast, when the clipboard refuses the write', async () => {
    jest.useFakeTimers();
    try {
      writeText.mockRejectedValue(new Error('Document is not focused'));
      const api = fakeApi({
        proven: true,
        exportEntry: jest
          .fn()
          .mockResolvedValue({ ...ENTRIES[2], type: 'login', password: 'x' })
      });
      const panel = await panelWith(api);
      rightClick(rowOf(panel, 'nas/ugos'));
      await choose('passkey-vault:row-copy');
      // Past the retries' deadline: the offer takes over and the copy resolves false.
      await jest.advanceTimersByTimeAsync(20000);
      const [message, type, options] = mockEmit.mock.calls[0];
      expect(message).toBe('Clipboard refused - copy **nas/ugos** again');
      expect(type).toBe('warning');
      expect((options as any).autoClose).toBe(false);
      expect(mockEmit.mock.calls.some(([, kind]) => kind === 'success')).toBe(
        false
      );
    } finally {
      jest.useRealTimers();
    }
  });

  it('asks a passkey of this hostname outside the window and sends its proof to the export', async () => {
    const get = fakePasskey();
    const api = fakeApi({
      exportEntry: jest
        .fn()
        .mockResolvedValue({ ...ENTRIES[2], type: 'login', password: 'x' })
    });
    const panel = await panelWith(api);
    rightClick(rowOf(panel, 'nas/ugos'));
    await choose('passkey-vault:row-copy');
    await flush();
    await flush();
    expect(get).toHaveBeenCalled();
    expect(api.exportEntry).toHaveBeenCalledWith('nas/ugos', {
      cred_id: 'AAEC',
      prf: 'CQkJ'
    });
  });

  it('copies nothing and raises no toast when the proof is cancelled', async () => {
    answerDialogs({});
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValue(status({ slots: [{ type: 'recovery' }] })),
      exportEntry: jest.fn()
    });
    const panel = await panelWith(api);
    rightClick(rowOf(panel, 'nas/ugos'));
    await choose('passkey-vault:row-copy');
    await flush();
    await flush();
    expect(api.exportEntry).not.toHaveBeenCalled();
    expect(writeText).not.toHaveBeenCalled();
    expect(mockEmit).not.toHaveBeenCalled();
  });
});

// --------------------------------------------------------------------------- //
// the entry form, the settings wiring
// --------------------------------------------------------------------------- //

describe('EntryForm', () => {
  it('never lets the browser autofill the password and fills it on Generate', async () => {
    const form = new EntryForm(async () => 'fresh-generated');
    expect(form.password.type).toBe('password');
    expect(form.password.autocomplete).toBe('new-password');
    form.generate.click();
    await flush();
    expect(form.password.value).toBe('fresh-generated');
  });

  it('says in Edit that a generated password replaces the current one', async () => {
    const form = new EntryForm(async () => 'fresh-generated', ENTRIES[0]);
    form.generate.click();
    await flush();
    expect(form.node.textContent).toContain(
      'Save replaces the current password'
    );
    expect(form.node.textContent).not.toContain(
      'Leave empty to keep the current password'
    );
    // Cleared again, the field keeps the current password, and the line says so.
    form.password.value = '';
    form.password.dispatchEvent(new Event('input'));
    expect(form.node.textContent).toContain(
      'Leave empty to keep the current password'
    );
    expect(form.getValue()).not.toHaveProperty('password');
    // Typed by hand, a password replaces the current one as a generated one does.
    form.password.value = 'typed by hand';
    form.password.dispatchEvent(new Event('input'));
    expect(form.node.textContent).toContain(
      'Save replaces the current password'
    );
  });

  it('keeps the replace rule beside a failed Generate that follows a successful one', async () => {
    const generate = jest
      .fn()
      .mockResolvedValueOnce('first-generated')
      .mockRejectedValue(new Error('No connection to the server'));
    const form = new EntryForm(generate, ENTRIES[0]);
    form.generate.click();
    await flush();
    form.generate.click();
    await flush();
    expect(form.node.textContent).toContain(
      'No password was generated: No connection to the server. Save replaces the current password'
    );
    expect(form.getValue().password).toBe('first-generated');
    // A second failure replaces the first; it does not stack on it.
    form.generate.click();
    await flush();
    expect(form.node.textContent).toContain(
      'No password was generated: No connection to the server. Save replaces the current password'
    );
    expect(form.node.textContent).not.toContain(
      'server. No password was generated'
    );
  });

  it('clears a failed Generate line in Add once a password is generated', async () => {
    const generate = jest
      .fn()
      .mockRejectedValueOnce(new Error('the vault is locked'))
      .mockResolvedValue('fresh-generated');
    const form = new EntryForm(generate);
    form.generate.click();
    await flush();
    expect(form.node.textContent).toContain('No password was generated');
    form.generate.click();
    await flush();
    expect(form.node.textContent).not.toContain('No password was generated');
  });

  it('requires a name and leaves an empty password out of an edit', () => {
    const form = new EntryForm(async () => 'x', ENTRIES[0]);
    // Edit can change the name, which renames the entry.
    expect(form.name.readOnly).toBe(false);
    expect(form.getValue()).not.toHaveProperty('password');
    const empty = new EntryForm(async () => 'x');
    expect(
      empty.name.validationMessage || empty.name.validity.customError
    ).toBeTruthy();
  });

  it('asks the password in one field with nothing to tick, in Add and in Edit', () => {
    for (const entry of [undefined, ENTRIES[0]]) {
      const form = new EntryForm(async () => 'x', entry);
      expect(form.node.querySelectorAll('input[type="password"]')).toHaveLength(
        1
      );
      expect(form.node.querySelector('input[type="checkbox"]')).toBeNull();
      form.password.value = 'typed by hand';
      form.password.dispatchEvent(new Event('input'));
      expect(form.getValue().password).toBe('typed by hand');
    }
  });

  it('shows Edit with the same visible fields as Add, the name read-only, plus the keep-password help', () => {
    const shown = (form: EntryForm) =>
      Array.from(form.node.querySelectorAll('.jp-PasskeyVaultForm-field'))
        .filter(f => !(f as HTMLElement).hidden)
        .map(f => f.querySelector('.jp-PasskeyVaultForm-label')!.textContent);
    const edit = new EntryForm(async () => 'x', ENTRIES[0]);
    const add = new EntryForm(async () => 'x');
    expect(shown(edit)).toEqual([
      'Name',
      'Username',
      'Password',
      'URL',
      'Category',
      'Notes'
    ]);
    expect(shown(add)).toEqual(shown(edit));
    expect(edit.name.value).toBe(ENTRIES[0].name);
    expect(edit.node.textContent).toContain(
      'Leave empty to keep the current password'
    );
    expect(add.node.textContent).not.toContain('Leave empty');
  });

  it('refuses a name already in use before the dialog closes', () => {
    const form = new EntryForm(async () => 'x', undefined, ['github/api']);
    Widget.attach(form, document.body);
    form.name.value = 'github/api';
    form.name.dispatchEvent(new Event('input', { bubbles: true }));
    expect(form.name.validationMessage).toContain('already exists');
    expect(form.node.textContent).toContain(
      'An entry named github/api already exists'
    );
    form.dispose();
  });

  it('lets Enter type a line break in Notes', () => {
    const form = new EntryForm(async () => 'x');
    Widget.attach(form, document.body);
    const reachedDialog = jest.fn();
    form.node.addEventListener('keydown', reachedDialog, true);
    form.notes.dispatchEvent(
      new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })
    );
    // Dialog's handler, which prevents Enter's default, never sees it.
    expect(reachedDialog).not.toHaveBeenCalled();
    // Nor Enter on Generate, which then does its click.
    form.generate.dispatchEvent(
      new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })
    );
    expect(reachedDialog).not.toHaveBeenCalled();
    form.name.dispatchEvent(
      new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })
    );
    expect(reachedDialog).toHaveBeenCalledTimes(1);
    form.dispose();
  });

  it('offers each category in use once and sorted, and returns a typed one as typed', () => {
    const form = new EntryForm(
      async () => 'x',
      undefined,
      [],
      ['infra', '', 'home', 'infra']
    );
    Widget.attach(form, document.body);
    const toggle = form.node.querySelector(
      'button[aria-label="Existing categories"]'
    ) as HTMLButtonElement;
    toggle.click();
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    const menu = document.querySelector(
      '.jp-PasskeyVaultForm-categoryMenu'
    ) as HTMLElement;
    expect(
      Array.from(menu.querySelectorAll('.lm-Menu-itemLabel')).map(
        l => l.textContent
      )
    ).toEqual(['home', 'infra']);
    // Down to the first category, then Enter chooses it.
    menu.dispatchEvent(new KeyboardEvent('keydown', { keyCode: 40 }));
    menu.dispatchEvent(new KeyboardEvent('keydown', { keyCode: 13 }));
    expect(form.category.value).toBe('home');
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    expect(document.querySelector('.jp-PasskeyVaultForm-categoryMenu')).toBe(
      null
    );
    // An item focused without the arrow keys, as a screen reader can, is the one Enter chooses.
    toggle.click();
    const second = document.querySelectorAll(
      '.jp-PasskeyVaultForm-categoryMenu .lm-Menu-item'
    )[1] as HTMLElement;
    second.focus();
    second.dispatchEvent(
      new KeyboardEvent('keydown', { keyCode: 13, bubbles: true })
    );
    expect(form.category.value).toBe('infra');
    // A category the menu does not list is the value as typed.
    form.category.value = 'travel';
    expect(form.getValue().category).toBe('travel');
    // Focus moved out of the open list without a pointer press, as a screen reader
    // can: keys in the other fields do their own work and choose no category.
    toggle.click();
    menu.dispatchEvent(new KeyboardEvent('keydown', { keyCode: 40 }));
    form.username.focus();
    const typed = new KeyboardEvent('keydown', {
      key: 'a',
      keyCode: 65,
      bubbles: true,
      cancelable: true
    });
    form.username.dispatchEvent(typed);
    expect(typed.defaultPrevented).toBe(false);
    form.notes.focus();
    form.notes.dispatchEvent(
      new KeyboardEvent('keydown', { key: 'Enter', keyCode: 13, bubbles: true })
    );
    expect(form.category.value).toBe('travel');
    expect(form.getValue().category).toBe('travel');
    form.dispose();
    // A vault with no category has none to offer.
    const empty = new EntryForm(async () => 'x');
    expect(
      (
        empty.node.querySelector(
          'button[aria-label="Existing categories"]'
        ) as HTMLButtonElement
      ).disabled
    ).toBe(true);
  });

  it('says so when Generate fails, and leaves the field as it was', async () => {
    const form = new EntryForm(async () => {
      throw new Error('the Jupyter server did not answer');
    });
    form.password.value = 'typed';
    form.generate.click();
    await flush();
    expect(form.password.value).toBe('typed');
    expect(form.node.textContent).toContain(
      'No password was generated: the Jupyter server did not answer'
    );
  });
});

describe('editEntry', () => {
  const { editEntry } = jest.requireActual('../vault/dialogs');
  // What the form's own controls do on load: CRLF to LF, line breaks dropped.
  const loaded = {
    ...ENTRIES[2],
    notes: 'rack 1\r\nshelf 2',
    url: 'https://nas.example\n'
  };

  it('answers only the name when nothing was changed, whatever the form did on load', async () => {
    mockLaunch.mockResolvedValue({ button: { accept: true } });
    const value = await editEntry(async () => 'x', loaded);
    expect(value).toEqual({ name: 'nas/ugos' });
  });

  it('answers the fields the user changed and a typed password', async () => {
    mockLaunch.mockImplementation(async (dialog: any) => {
      dialog.options.body.username.value = 'k2';
      dialog.options.body.password.value = 'new pass';
      return { button: { accept: true } };
    });
    const value = await editEntry(async () => 'x', loaded);
    expect(value).toEqual({
      name: 'nas/ugos',
      username: 'k2',
      password: 'new pass'
    });
  });
});

describe('confirmDelete', () => {
  const { confirmDelete } = jest.requireActual('../vault/dialogs');

  it('makes Cancel the button Enter presses', async () => {
    let options: any;
    mockLaunch.mockImplementation(async (dialog: any) => {
      options = dialog.options;
      return { button: { label: 'Cancel' } };
    });
    await expect(confirmDelete('nas/ugos')).resolves.toBe(false);
    // The default is the button that does not accept: Cancel.
    expect(options.buttons[options.defaultButton].accept).toBe(false);
  });

  it('confirms on the Delete button, translated or not', async () => {
    // The pressed button is the one of the dialog whose label reads Delete.
    mockLaunch.mockImplementation(async (dialog: any) => ({
      button: dialog.options.buttons[1]
    }));
    await expect(confirmDelete('nas/ugos')).resolves.toBe(true);

    setTranslator({ load: () => ({ __: (s: string) => `<${s}>` }) } as any);
    try {
      await expect(confirmDelete('nas/ugos')).resolves.toBe(true);
    } finally {
      setTranslator(null);
    }
  });
});

describe('the password and authenticator app', () => {
  const PASSWORD = {
    type: 'password' as const,
    created: '2026-10-02T10:00:00Z'
  };
  const APP = { created: '2026-10-02T10:00:00Z' };
  const NO_PASSKEY = [{ type: 'recovery' as const }];
  const ADD = 'Add password and authenticator app';
  const UNLOCK = 'Unlock with password';
  const withMfa = (over: Partial<IStatus> = {}) =>
    status({
      slots: [...status().slots, PASSWORD],
      authenticator: APP,
      ...over
    });
  const setupKey = (body: any): string =>
    body.node.querySelector('.jp-PasskeyVaultForm-setupKey').textContent;

  async function openCog(api: any): Promise<VaultPanel> {
    const panel = await panelWith(api);
    (
      panel.node.querySelector(
        'button[title="Vault settings and security"]'
      ) as HTMLElement
    ).click();
    return panel;
  }

  async function settle(): Promise<void> {
    for (let i = 0; i < 4; i++) {
      await flush();
    }
  }

  it('makes a setup key of 160 bits in base32, and the address a QR code carries', () => {
    const key = newSetupKey();
    expect(key).toMatch(/^[A-Z2-7]{32}$/);
    expect(newSetupKey()).not.toBe(key);
    expect(otpauthUri('ABCD2345', 'lab.example.com')).toBe(
      'otpauth://totp/JupyterLab%20vault%3Alab.example.com?secret=ABCD2345&issuer=JupyterLab%20vault'
    );
  });

  it('unlocks from the locked view with the password, then a code; the main button where this hostname has no passkey', async () => {
    mockAskSecret.mockResolvedValue({ accepted: true, value: 'everyday' });
    answerDialogs({ 'Unlock vault': true }, '123456');
    const locked = withMfa({ unlocked: false, remaining: null });
    const api = fakeApi({ status: jest.fn().mockResolvedValue(locked) });
    const panel = await panelWith(api);
    // Beside a passkey it is the second way in.
    expect(button(panel, 'Unlock with passkey').classList).toContain(
      'jp-mod-accept'
    );
    expect(button(panel, UNLOCK).classList).not.toContain('jp-mod-accept');
    button(panel, UNLOCK).click();
    await settle();
    expect(mockAskSecret).toHaveBeenCalledWith(
      'Enter the unlock password',
      1,
      'Unlock vault'
    );
    // The code's dialog: one field, Cancel and Unlock.
    const { options } = mockLaunch.mock.calls[0][0];
    expect(options.body.node.textContent).toBe(
      'Enter the code the authenticator app shows'
    );
    expect(options.buttons.map((b: any) => b.label)).toEqual([
      undefined,
      'Unlock'
    ]);
    expect(api.unlockPassword).toHaveBeenCalledWith('everyday', '123456', null);
    // The code is asked last: it stays right for less than a minute.
    expect(mockAskSecret.mock.invocationCallOrder[0]).toBeLessThan(
      mockLaunch.mock.invocationCallOrder[0]
    );
    panel.dispose();

    api.status.mockResolvedValue({
      ...locked,
      slots: [{ type: 'recovery' }, PASSWORD]
    });
    const other = await panelWith(api);
    expect(button(other, UNLOCK).classList).toContain('jp-mod-accept');
    // A cancelled password asks no code; a cancelled code sends nothing.
    api.unlockPassword.mockClear();
    mockLaunch.mockClear();
    mockAskSecret.mockResolvedValue({ accepted: false, value: null });
    button(other, UNLOCK).click();
    await settle();
    expect(mockLaunch).not.toHaveBeenCalled();
    mockAskSecret.mockResolvedValue({ accepted: true, value: 'everyday' });
    answerDialogs({});
    button(other, UNLOCK).click();
    await settle();
    expect(mockLaunch).toHaveBeenCalledTimes(1);
    expect(api.unlockPassword).not.toHaveBeenCalled();
    // No button without a password slot.
    api.status.mockResolvedValue(status({ unlocked: false, remaining: null }));
    await other.refresh();
    expect(() => button(other, UNLOCK)).toThrow();
  });

  it('adds the two from the cog view: the password twice, then a proof, then the app', async () => {
    const get = fakePasskey();
    mockAskSecret.mockResolvedValue({
      accepted: true,
      value: 'an everyday one'
    });
    const api = fakeApi({
      status: jest.fn().mockResolvedValue(
        status({
          authenticator: null,
          settings: {
            unlock_minutes: 240,
            password_min_length: 16,
            reveal_seconds: 60,
            rotate_days: 365
          }
        })
      )
    });
    const panel = await openCog(api);
    answerDialogs({ [ADD]: true }, '222222');
    api.status.mockResolvedValue(withMfa());
    addMethod(panel, 'mfa');
    // Nothing is added yet, so both methods can be chosen.
    expect(mockChoose).toHaveBeenCalledWith({ passkey: {}, mfa: {} });
    await settle();
    expect(mockAskSecret).toHaveBeenCalledWith(
      'Enter the new unlock password, at least 16 characters',
      2,
      ADD,
      { minLength: 16 }
    );
    expect(api.addMfa).toHaveBeenCalledWith(
      'an everyday one',
      expect.stringMatching(/^[A-Z2-7]{32}$/),
      '222222',
      { cred_id: 'AAEC', prf: 'CQkJ' }
    );
    // The password, then the proof, then the app: its code is typed last.
    const [typed, proven, scanned] = [mockAskSecret, get, mockLaunch].map(
      mock => mock.mock.invocationCallOrder[0]
    );
    expect(typed).toBeLessThan(proven);
    expect(proven).toBeLessThan(scanned);
    expect(mockLaunch.mock.calls[0][0].options.title).toBe(ADD);
    expect(lines(panel)).toEqual([]);
    expect(successes()).toEqual(['Password and authenticator app added']);
    // The re-read shows the method, to the minute, and a second one cannot be chosen.
    expect(text(panel)).toContain(
      'Password and authenticator appAdded 2026-10-02 10:00 UTC'
    );
    button(panel, 'Add unlock method').click();
    expect(mockChoose.mock.lastCall[0].mfa).toEqual({
      unavailable: 'Added 2026-10-02 10:00 UTC. Remove it to add another.'
    });
    // One Remove, in two steps, removes both.
    const remove = () =>
      panel.node.querySelector('[data-focus-key="mfa"]') as HTMLButtonElement;
    const now = jest.spyOn(Date, 'now').mockReturnValue(1000);
    remove().click();
    expect(remove().textContent).toBe('Confirm');
    now.mockReturnValue(1000 + ARM_DELAY_MS);
    remove().click();
    now.mockRestore();
    await flush();
    expect(api.removeMfa).toHaveBeenCalledTimes(1);
    expect(lines(panel)).toEqual([]);
    // One notification for each action.
    expect(successes()).toEqual([
      'Password and authenticator app added',
      'Password and authenticator app removed'
    ]);
  });

  it('shows the longest not-confirmed line whole in a notification', async () => {
    fakePasskey();
    mockAskSecret.mockResolvedValue({
      accepted: true,
      value: 'a long password'
    });
    const gone = new NoAnswer();
    const api = fakeApi({
      status: jest.fn().mockResolvedValue(status({ authenticator: null })),
      addMfa: jest.fn().mockRejectedValue(gone)
    });
    const panel = await openCog(api);
    answerDialogs({ [ADD]: true }, '222222');
    api.status.mockRejectedValue(gone);
    addMethod(panel, 'mfa');
    await settle();
    expect(toasts()).toEqual([
      [
        'error',
        'Password and app add not confirmed - retry when the server answers.'
      ]
    ]);
  });

  it.each([403, 404] as const)(
    "keeps the app's unused entry whole in a notification after the page's own line for a %i that is not the vault's",
    async code => {
      fakePasskey();
      mockAskSecret.mockResolvedValue({
        accepted: true,
        value: 'a long password'
      });
      const refused = await notTheVault(code);
      // The proxy page's line is short now; a long reason keeps the cut exercised.
      const long = new VaultError(
        refused.status,
        `${refused.message} ${'the proxy page answered instead. '.repeat(3)}`
      );
      const api = fakeApi({
        status: jest.fn().mockResolvedValue(status({ authenticator: null })),
        addMfa: jest.fn().mockRejectedValue(long)
      });
      const panel = await openCog(api);
      answerDialogs({ [ADD]: true }, '222222');
      addMethod(panel, 'mfa');
      await settle();
      // toasts() holds it to 140 characters: the reason is cut, never the clause.
      const [[kind, line], ...more] = toasts();
      expect(more).toEqual([]);
      expect(kind).toBe('error');
      expect(line).toMatch(
        /…; the authenticator entry is unused - delete it in the app\.$/
      );
      expect(line).toHaveLength(TOAST_LIMIT);
      const cut = line.slice(0, line.indexOf('…'));
      expect(sentence(long.message).startsWith(cut)).toBe(true);
    }
  );

  it('adds nothing when the password dialog, the proof or the app dialog is cancelled', async () => {
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValue(status({ slots: NO_PASSKEY, authenticator: null }))
    });
    const panel = await openCog(api);
    const no = { accepted: false, value: null };
    const yes = { accepted: true, value: 'an everyday one' };
    // The password dialog.
    mockAskSecret.mockResolvedValue(no);
    addMethod(panel, 'mfa');
    await settle();
    expect(mockAskSecret).toHaveBeenCalledTimes(1);
    // The proof: with no passkey for this hostname, the recovery passphrase.
    mockAskSecret.mockResolvedValueOnce(yes).mockResolvedValueOnce(no);
    addMethod(panel, 'mfa');
    await settle();
    expect(mockAskSecret).toHaveBeenCalledTimes(3);
    expect(mockLaunch).not.toHaveBeenCalled();
    // The app's dialog.
    mockAskSecret.mockResolvedValue(yes);
    answerDialogs({});
    addMethod(panel, 'mfa');
    await settle();
    expect(mockLaunch).toHaveBeenCalledTimes(1);
    expect(api.addMfa).not.toHaveBeenCalled();
  });

  it('asks a passkey first; a code next when the action takes one; then the recovery passphrase', async () => {
    mockAskSecret.mockResolvedValue({ accepted: true, value: 'words' });
    const get = fakePasskey();
    const api = fakeApi();
    expect(
      await askProof(api, status({ authenticator: APP }), HOST, 'T', true)
    ).toEqual({ cred_id: 'AAEC', prf: 'CQkJ' });
    expect(mockLaunch).not.toHaveBeenCalled();

    // No passkey for this hostname: a code of the authenticator app, for the actions
    // that take one (add passkey, add MFA, replace recovery), on an unlocked vault.
    const unlocked = status({ slots: NO_PASSKEY, authenticator: APP });
    answerDialogs({ T: true }, '123456');
    expect(await askProof(api, unlocked, HOST, 'T', true)).toEqual({
      code: '123456'
    });

    // The code dialog offers the recovery passphrase instead.
    answerDialogs({ T: 'Use recovery passphrase' });
    expect(await askProof(api, unlocked, HOST, 'T', true)).toEqual({
      current: 'words'
    });
    expect(mockAskSecret).toHaveBeenLastCalledWith(
      'Enter the current recovery passphrase',
      1,
      'T',
      undefined,
      undefined
    );

    // A rotation passes no `code`: the same vault asks the passphrase at once.
    mockLaunch.mockClear();
    expect(await askProof(api, unlocked, HOST, 'T')).toEqual({
      current: 'words'
    });
    expect(mockLaunch).not.toHaveBeenCalled();

    // A locked vault offers no code: a code proves only through an unlocked vault.
    const locked = status({
      slots: NO_PASSKEY,
      authenticator: APP,
      unlocked: false,
      remaining: null
    });
    expect(await askProof(api, locked, HOST, 'T', true)).toEqual({
      current: 'words'
    });
    expect(mockLaunch).not.toHaveBeenCalled();

    // Cancelled: null.
    answerDialogs({});
    expect(await askProof(api, unlocked, HOST, 'T', true)).toBeNull();

    // A passkey that does not answer leaves the code, and the prompt says why.
    get.mockRejectedValue(new DOMException('x', 'NotAllowedError'));
    answerDialogs({ T: true }, '123456');
    expect(
      await askProof(api, status({ authenticator: APP }), HOST, 'T', true)
    ).toEqual({ code: '123456' });
    expect(mockLaunch.mock.lastCall[0].options.body.node.textContent).toBe(
      'No passkey answered - enter a code of the authenticator app instead'
    );
  });

  it.each<[string, VaultError]>([
    ['a lost answer', new NoAnswer()],
    ['a 5xx answer', new VaultError(500, 'vault proof-check failed: disk')],
    [
      "a 403 that is not the vault's",
      new VaultError(403, 'the vault did not answer (HTTP 403)')
    ],
    ['a missing vault', new VaultError(400, 'no vault at /tmp/vault.json')]
  ])('asks no second time after %s', async (_what, failure) => {
    mockAskSecret
      .mockResolvedValueOnce({ accepted: true, value: 'words' })
      .mockResolvedValue({ accepted: false, value: null });
    const api = fakeApi({
      checkRecovery: jest.fn().mockRejectedValue(failure)
    });
    await expect(
      askProof(api, status({ slots: NO_PASSKEY }), HOST, 'T')
    ).rejects.toBe(failure);
    expect(mockAskSecret).toHaveBeenCalledTimes(1);
  });

  it('checks neither a passkey nor a code: a check would use the code up', async () => {
    fakePasskey();
    const api = fakeApi();
    await askProof(api, status({ authenticator: APP }), HOST, 'T', true);
    answerDialogs({ T: true }, '123456');
    await askProof(
      api,
      status({ slots: NO_PASSKEY, authenticator: APP }),
      HOST,
      'T',
      true
    );
    expect(api.checkRecovery).not.toHaveBeenCalled();
  });

  it('adds the app whose setup key the dialog shows, with the password; a wrong code opens it again with the same key', async () => {
    const api = fakeApi({
      addMfa: jest
        .fn()
        .mockRejectedValueOnce(new VaultError(403, 'wrong code'))
        .mockResolvedValue(undefined)
    });
    const proof = { current: 'words' };
    answerDialogs({ [ADD]: true }, '111111');
    expect(await registerMfa(api, 'everyday', proof, HOST, ADD)).toBe(true);
    const [first, second] = mockLaunch.mock.calls.map(c => c[0].options.body);
    // In groups of four, as an app shows a key.
    expect(setupKey(first)).toMatch(/^([A-Z2-7]{4} ){7}[A-Z2-7]{4}$/);
    expect(setupKey(second)).toBe(setupKey(first));
    expect(first.node.querySelector('svg[role="img"] path')).not.toBeNull();
    expect(first.node.textContent).not.toContain('Wrong code');
    expect(second.node.textContent).toContain(
      'Wrong code. Enter the code the app shows now.'
    );
    const key = setupKey(first).replace(/ /g, '');
    expect(api.addMfa.mock.calls).toEqual([
      ['everyday', key, '111111', proof],
      ['everyday', key, '111111', proof]
    ]);

    // Cancelled: nothing is sent. Any other refusal is the caller's to report.
    api.addMfa.mockClear();
    answerDialogs({});
    expect(await registerMfa(api, 'everyday', proof, HOST, ADD)).toBe(false);
    expect(api.addMfa).not.toHaveBeenCalled();
    // The server refused after the app took the setup key: the line names the app's
    // entry, which gives codes of a key the vault does not hold.
    api.addMfa.mockRejectedValue(
      new VaultError(403, 'wrong recovery passphrase')
    );
    answerDialogs({ [ADD]: true }, '111111');
    const refused = await registerMfa(api, 'everyday', proof, HOST, ADD).catch(
      e => e
    );
    expect(refused).toBeInstanceOf(VaultError);
    expect(refused.status).toBe(403);
    expect(refused.message).toBe(
      'wrong recovery passphrase; the authenticator entry is unused - delete it in the app'
    );
    expect(api.addMfa).toHaveBeenCalledTimes(1);
    // A lost answer and a 5xx answer are not refusals: the two may have been added,
    // so nothing is said about the app's entry.
    for (const unknown of [new NoAnswer(), new NoAnswer(504)]) {
      api.addMfa.mockRejectedValue(unknown);
      answerDialogs({ [ADD]: true }, '111111');
      await expect(registerMfa(api, 'everyday', proof, HOST, ADD)).rejects.toBe(
        unknown
      );
    }
  });

  it('offers no Remove on a locked vault, and still offers to add a method', async () => {
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValue(withMfa({ unlocked: false, remaining: null }))
    });
    const panel = await openCog(api);
    expect(panel.node.querySelector('[data-focus-key="mfa"]')).toBeNull();
    expect(text(panel)).toContain(
      'Unlock the vault to remove an unlock method.'
    );
    // A proof, not an unlock, adds a method: offered locked as well.
    expect(button(panel, 'Add unlock method')).toBeTruthy();
  });

  it('redraws when the two are added or removed elsewhere', async () => {
    const api = fakeApi({
      status: jest.fn().mockResolvedValue(status({ authenticator: null }))
    });
    const panel = await openCog(api);
    api.status.mockResolvedValue(withMfa());
    await (panel as any)._tick();
    expect(text(panel)).toContain(
      'Password and authenticator appAdded 2026-10-02 10:00 UTC'
    );
  });

  it('takes no code for a password an earlier build added without an app, and says which half is there', async () => {
    // 1.1.28 to 1.1.31 added the password and the app apart from each other.
    mockAskSecret.mockResolvedValue({ accepted: true, value: 'everyday' });
    const lone = status({
      slots: [...status().slots, PASSWORD],
      authenticator: null
    });
    const api = fakeApi({
      status: jest
        .fn()
        .mockResolvedValue({ ...lone, unlocked: false, remaining: null })
    });
    const panel = await panelWith(api);
    button(panel, UNLOCK).click();
    await settle();
    expect(mockLaunch).not.toHaveBeenCalled();
    expect(api.unlockPassword).toHaveBeenCalledWith(
      'everyday',
      undefined,
      null
    );
    panel.dispose();

    api.status.mockResolvedValue(lone);
    const cog = await openCog(api);
    const row = () =>
      (cog.node.querySelector('[data-method="mfa"]') as HTMLElement)
        .textContent;
    expect(row()).toBe(
      'Password and authenticator appPassword only, added 2026-10-02 10:00 UTCRemove'
    );
    api.status.mockResolvedValue(status({ authenticator: APP }));
    await cog.refresh();
    expect(row()).toBe(
      'Password and authenticator appApp only, added 2026-10-02 10:00 UTCRemove'
    );
    // Neither half can be completed: the method is removed and added again.
    button(cog, 'Add unlock method').click();
    expect(mockChoose.mock.lastCall[0].mfa).toEqual({
      unavailable: 'Added 2026-10-02 10:00 UTC. Remove it to add another.'
    });
  });

  it('puts the unlock password before the recovery passphrase in the popup, after a code', async () => {
    mockViewEntry.mockResolvedValue(null);
    const api = fakeApi({ status: jest.fn().mockResolvedValue(withMfa()) });
    const panel = await panelWith(api);
    (
      panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
    ).click();
    await flush();
    expect(mockViewEntry.mock.calls[0][1].typed).toEqual([
      'code',
      'password',
      'passphrase'
    ]);
  });
});

describe('the dialog that offers the unlock methods', () => {
  const { chooseUnlockMethod } = jest.requireActual('../vault/dialogs');
  const methods = (dialog: any): HTMLButtonElement[] =>
    Array.from(dialog.options.body.node.querySelectorAll('button'));
  const options = (dialog: any): [string, string, boolean][] =>
    methods(dialog).map(button => {
      const [name, help] = Array.from(button.children);
      // The button is named by the method and described by the line under it.
      expect(button.getAttribute('aria-labelledby')).toBe(name.id);
      expect(button.getAttribute('aria-describedby')).toBe(help.id);
      return [
        name.textContent as string,
        help.textContent as string,
        button.disabled
      ];
    });
  const press = (dialog: any, kind: string): void =>
    (
      dialog.options.body.node.querySelector(
        `button[data-method="${kind}"]`
      ) as HTMLButtonElement
    ).click();

  it('offers a passkey, and a password with an authenticator app, as buttons with one line each', async () => {
    answerDialogs({});
    // Cancelled: no method.
    expect(await chooseUnlockMethod({ passkey: {}, mfa: {} })).toBeNull();
    const dialog = mockLaunch.mock.calls[0][0];
    expect(dialog.options.title).toBe('Add unlock method');
    // Cancel is the dialog's only button of its own: a press on a method chooses it.
    expect(dialog.options.buttons).toEqual([{ accept: false }]);
    expect(dialog.options.focusNodeSelector).toBe(
      '.jp-PasskeyVaultForm-choice:enabled'
    );
    expect(options(dialog)).toEqual([
      ['Passkey', 'Face, PIN or security key.', false],
      [
        'Password and authenticator app',
        'A password, then a 6-digit code from your phone.',
        false
      ]
    ]);
  });

  it('says why a method cannot be chosen, and returns the method pressed', async () => {
    mockLaunch.mockImplementation(async (dialog: any) => {
      // A method that cannot be added is a disabled button: a press does nothing.
      press(dialog, 'mfa');
      expect(dialog.rejected).toBe(false);
      // A press on a method chooses it and closes the dialog.
      press(dialog, 'passkey');
      expect(dialog.rejected).toBe(true);
      return { button: { accept: false } };
    });
    const states = {
      passkey: {},
      mfa: {
        unavailable: 'Added 2026-10-02 10:00 UTC. Remove it to add another.'
      }
    };
    expect(await chooseUnlockMethod(states)).toBe('passkey');
    expect(options(mockLaunch.mock.calls[0][0])).toEqual([
      ['Passkey', 'Face, PIN or security key.', false],
      [
        'Password and authenticator app',
        'Added 2026-10-02 10:00 UTC. Remove it to add another.',
        true
      ]
    ]);
  });

  it('offers the set-up choice in order, with one line each, and Later in place of Cancel', async () => {
    answerDialogs({});
    await chooseUnlockMethod({ passkey: {}, mfa: {}, later: {} });
    const dialog = mockLaunch.mock.calls[0][0];
    expect(dialog.options.buttons).toEqual([]);
    expect(options(dialog)).toEqual([
      ['Passkey', 'Face, PIN or security key.', false],
      [
        'Password and authenticator app',
        'A password, then a 6-digit code from your phone.',
        false
      ],
      ['Later', 'Only the recovery passphrase opens the vault for now.', false]
    ]);
  });

  it('returns Later when it is pressed', async () => {
    mockLaunch.mockImplementation(async (dialog: any) => {
      press(dialog, 'later');
      return { button: { accept: false } };
    });
    expect(await chooseUnlockMethod({ mfa: {}, later: {} })).toBe('later');
  });

  it('shows the reason of a dialog opened again above the buttons, read with the focused one', async () => {
    answerDialogs({});
    await chooseUnlockMethod(
      { mfa: {}, later: {} },
      undefined,
      'Adding the passkey was cancelled.'
    );
    const { body } = mockLaunch.mock.calls[0][0].options;
    const line = body.node.firstChild;
    expect(line.textContent).toBe('Adding the passkey was cancelled.');
    expect(line.dataset.state).toBe('mismatch');
    expect(
      methods(mockLaunch.mock.calls[0][0])[0].getAttribute('aria-describedby')
    ).toContain(line.id);
  });

  it('keeps the arrow keys from Dialog with no footer button, where they would throw', async () => {
    const reached = async (states: any): Promise<boolean> => {
      let hit = false;
      mockLaunch.mockImplementation(async (dialog: any) => {
        const body = dialog.options.body;
        Widget.attach(body, document.body);
        const reachedDialog = (): void => {
          hit = true;
        };
        body.node.addEventListener('keydown', reachedDialog, true);
        methods(dialog)[0].dispatchEvent(
          new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true })
        );
        body.dispose();
        return { button: { accept: false } };
      });
      await chooseUnlockMethod(states);
      return hit;
    };
    expect(await reached({ mfa: {}, later: {} })).toBe(false);
    // With a Cancel button the arrow keys reach it, as Dialog intends.
    expect(await reached({ passkey: {}, mfa: {} })).toBe(true);
  });

  it('lets Enter on a method press it instead of the default dialog button', async () => {
    mockLaunch.mockImplementation(async (dialog: any) => {
      const body = dialog.options.body;
      Widget.attach(body, document.body);
      const reachedDialog = jest.fn();
      body.node.addEventListener('keydown', reachedDialog, true);
      methods(dialog)[0].dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })
      );
      expect(reachedDialog).not.toHaveBeenCalled();
      body.dispose();
      return { button: { accept: false } };
    });
    await chooseUnlockMethod({ passkey: {}, mfa: {} });
    expect(mockLaunch).toHaveBeenCalledTimes(1);
  });
});

describe('viewEntry', () => {
  // The panel tests replace viewEntry; this is the function itself.
  const { viewEntry } = jest.requireActual('../vault/dialogs');
  const how = {
    proven: () => false,
    passkey: jest.fn(),
    reveal: jest.fn(),
    typed: ['passphrase']
  };

  it('tells the pressed button by its label, translated or not', async () => {
    const pressed = async (label: string) => {
      answerDialogs({ 'nas/ugos': label });
      return viewEntry(ENTRIES[2], how);
    };
    expect(await pressed('Edit')).toBe('edit');
    expect(await pressed('Delete')).toBe('delete');
    expect(await pressed('Close')).toBeNull();

    setTranslator({ load: () => ({ __: (s: string) => `<${s}>` }) } as any);
    try {
      expect(await pressed('<Edit>')).toBe('edit');
      expect(await pressed('<Delete>')).toBe('delete');
      expect(await pressed('<Close>')).toBeNull();
    } finally {
      setTranslator(null);
    }
  });
});

describe('askRevealProof', () => {
  /** A vault with a code, an unlock password and the passphrase, and no passkey. */
  const typed = () =>
    status({
      slots: [
        { type: 'recovery', kdf: 'argon2id' },
        { type: 'password', kdf: 'argon2id', created: '2026-10-02T10:00:00Z' }
      ],
      authenticator: { created: '2026-10-02T10:00:00Z' }
    });

  it('asks the typed proofs in the order code, password, passphrase', async () => {
    const asked: string[] = [];
    mockLaunch.mockImplementation(async (dialog: any) => {
      const { body, buttons } = dialog.options;
      asked.push(body.node.textContent);
      // The passphrase's own Use button cycles back to the code: cancel there.
      const next =
        asked.length < 3
          ? buttons.find((b: any) => b.label?.startsWith('Use '))
          : undefined;
      return { button: next ?? { accept: false } };
    });
    expect(
      await askRevealProof(fakeApi(), typed(), HOST, 'Copy JSON')
    ).toBeNull();
    expect(asked).toEqual([
      'Enter a code of the authenticator app',
      'Enter the unlock password',
      'Enter the recovery passphrase'
    ]);
    expect(
      mockLaunch.mock.calls.map(call =>
        call[0].options.buttons.map((b: any) => b.label)
      )
    ).toEqual([
      [undefined, 'Use the unlock password', 'Submit'],
      [undefined, 'Use the recovery passphrase', 'Submit'],
      [undefined, 'Use a code of the authenticator app', 'Submit']
    ]);
    expect(mockAskSecret).not.toHaveBeenCalled();
  });

  it('checks the recovery passphrase as it is typed, and asks again after a wrong one', async () => {
    const checkRecovery = jest
      .fn()
      .mockRejectedValueOnce(new VaultError(403, 'wrong recovery passphrase'))
      .mockResolvedValue(undefined);
    const values = ['wrong words', 'right words'];
    mockLaunch.mockImplementation(async (dialog: any) => {
      dialog.options.body.value.value = values.shift();
      return { button: { accept: true } };
    });
    const noPasskey = status({ slots: [{ type: 'recovery' }] });
    expect(
      await askRevealProof(
        fakeApi({ checkRecovery }),
        noPasskey,
        HOST,
        'Copy JSON'
      )
    ).toEqual({ current: 'right words' });
    expect(checkRecovery.mock.calls).toEqual([
      ['wrong words'],
      ['right words']
    ]);
    expect(mockLaunch.mock.calls[1][0].options.body.node.textContent).toContain(
      'Wrong recovery passphrase'
    );
    expect(mockLaunch.mock.calls[0][0].options.body.value.type).toBe(
      'password'
    );
  });

  it("asks no proof in this tab's reveal window", async () => {
    expect(
      await askRevealProof(
        fakeApi({ proven: true }),
        typed(),
        HOST,
        'Copy JSON'
      )
    ).toBeUndefined();
    expect(mockLaunch).not.toHaveBeenCalled();
  });
});

describe('EntryView', () => {
  const SECRET = 's3cret-value';

  const PASSKEY: Proof = { cred_id: 'AAEC', prf: 'CQkJ' };

  /** A popup that asks a proof and whose passkey answers, unless `over` says otherwise. */
  function view(
    reveal: (proof?: Proof) => Promise<string>,
    over: Record<string, any> = {}
  ): EntryView {
    const v = new EntryView(ENTRIES[2], {
      proven: () => false,
      passkey: async () => PASSKEY,
      reveal,
      typed: ['passphrase'],
      ...over
    });
    Widget.attach(v, document.body);
    return v;
  }

  const line = (v: EntryView) =>
    v.node.querySelector('.jp-PasskeyVaultForm-help')!.textContent;
  const noPasskey = () =>
    Promise.reject(new VaultError(0, 'no passkey was added for this host'));

  it('shows the fields of Edit entry, every one read-only, and no copy button', () => {
    const v = view(async () => SECRET);
    const labels = Array.from(
      v.node.querySelectorAll('.jp-PasskeyVaultForm-label')
    ).map(l => l.textContent);
    expect(labels).toEqual([
      'Name',
      'Username',
      'Password',
      'URL',
      'Category',
      'Notes'
    ]);
    const controls = Array.from(
      v.node.querySelectorAll<HTMLInputElement>('input, textarea')
    );
    expect(controls.every(c => c.readOnly)).toBe(true);
    expect(controls[0].value).toBe('nas/ugos');
    expect(Array.from(v.node.querySelectorAll('button'))).toEqual([v.eye]);
    v.dispose();
  });

  it('keeps the password out of the page until a reveal returns it', () => {
    const reveal = jest.fn().mockResolvedValue(SECRET);
    const v = view(reveal);
    expect(v.password.type).toBe('password');
    expect(v.password.value).not.toContain(SECRET);
    expect(reveal).not.toHaveBeenCalled();
    v.dispose();
  });

  it('reveals once, then only hides and shows', async () => {
    const reveal = jest.fn().mockResolvedValue(SECRET);
    const v = view(reveal);
    // The icon is the state: a crossed eye while hidden, an open eye while shown.
    const icon = () =>
      (v.eye.querySelector('[data-icon]') as HTMLElement).dataset.icon;
    expect(icon()).toBe('jupyterlab-vault-extension:eye-off');
    v.eye.click();
    await flush();
    expect(v.password.type).toBe('text');
    expect(v.password.value).toBe(SECRET);
    expect(v.eye.getAttribute('aria-label')).toBe('Hide password');
    expect(icon()).toBe('jupyterlab-vault-extension:eye');
    v.eye.click();
    expect(v.password.type).toBe('password');
    expect(icon()).toBe('jupyterlab-vault-extension:eye-off');
    v.eye.click();
    expect(v.password.type).toBe('text');
    expect(reveal).toHaveBeenCalledTimes(1);
    // A click selects the whole shown password, for copying.
    v.password.click();
    expect(v.password.selectionStart).toBe(0);
    expect(v.password.selectionEnd).toBe(SECRET.length);
    v.dispose();
  });

  it('asks no proof while this tab has just unlocked or proven', async () => {
    const reveal = jest.fn().mockResolvedValue(SECRET);
    const passkey = jest.fn();
    const v = view(reveal, { proven: () => true, passkey });
    v.eye.click();
    await flush();
    expect(passkey).not.toHaveBeenCalled();
    expect(reveal).toHaveBeenCalledWith(undefined);
    expect(v.password.value).toBe(SECRET);
    expect(v.node.querySelector('.jp-PasskeyVaultForm-proof')).toBeNull();
    expect(line(v)).toBe('');
    v.dispose();
  });

  it('says why when the read with no proof is refused, and asks a proof once the minute is over', async () => {
    let proven = true;
    const reveal = jest
      .fn()
      .mockRejectedValueOnce(new VaultError(423, 'the vault is locked'))
      .mockResolvedValue(SECRET);
    const v = view(reveal, { proven: () => proven });
    v.eye.click();
    await flush();
    expect(line(v)).toBe('The password was not shown: the vault is locked');
    expect(v.password.value).not.toContain(SECRET);
    proven = false;
    v.eye.click();
    await flush();
    expect(reveal).toHaveBeenLastCalledWith(PASSKEY);
    expect(v.password.value).toBe(SECRET);
    v.dispose();
  });

  it('shows it is waiting from the click on the eye until the passkey request ends', async () => {
    const waiting = (v: EntryView) => ({
      busy: v.eye.getAttribute('aria-busy'),
      spinner: v.eye.querySelector('.jp-PasskeyVaultForm-spinner') !== null,
      line: v.node.querySelector('.jp-PasskeyVaultForm-help')!.textContent
    });
    const idle = { busy: null, spinner: false };
    // The wait covers the passkey request and the server's answer to its proof.
    const endings: [(end: any) => void, () => Promise<string>, string][] = [
      [end => end.resolve(PASSKEY), async () => SECRET, ''],
      [
        end => end.reject(new DOMException('x', 'NotAllowedError')),
        async () => SECRET,
        'No passkey answered. Enter the recovery passphrase to show the password.'
      ],
      [
        end => end.resolve(PASSKEY),
        () => Promise.reject(new VaultError(403, 'refused')),
        'The password was not shown: refused'
      ]
    ];
    for (const [finish, reveal, line] of endings) {
      const end: any = {};
      const v = view(reveal, {
        passkey: () =>
          new Promise<Proof>((resolve, reject) =>
            Object.assign(end, { resolve, reject })
          )
      });
      expect(waiting(v)).toEqual({ ...idle, line: '' });
      v.eye.click();
      expect(waiting(v)).toEqual({
        busy: 'true',
        spinner: true,
        line: 'Waiting for your passkey'
      });
      finish(end);
      await flush();
      expect(waiting(v)).toEqual({ ...idle, line });
      // The eye has its icon again: open after a password, crossed otherwise.
      expect(v.eye.querySelector('[data-icon]')).not.toBeNull();
      v.dispose();
    }
  });

  it('says so when the entry has no password', async () => {
    const v = view(jest.fn().mockResolvedValue(''));
    v.eye.click();
    await flush();
    expect(v.node.textContent).toContain('This entry has no password');
    v.dispose();
  });

  it('keeps the dots, says no error and asks the other proof when the passkey prompt is cancelled', async () => {
    const reveal = jest.fn();
    const v = view(reveal, {
      passkey: () => Promise.reject(new DOMException('x', 'NotAllowedError'))
    });
    v.eye.click();
    await flush();
    expect(v.password.type).toBe('password');
    expect(reveal).not.toHaveBeenCalled();
    expect(line(v)).toBe(
      'No passkey answered. Enter the recovery passphrase to show the password.'
    );
    expect(v.proof.isConnected).toBe(true);
    v.dispose();
  });

  it('asks the recovery passphrase in a row of its own when this hostname has no passkey', async () => {
    const reveal = jest.fn().mockResolvedValue(SECRET);
    const v = view(reveal, { passkey: noPasskey });
    // Until the eye is pressed the popup holds no field to type in.
    expect(v.proof.isConnected).toBe(false);
    v.eye.click();
    await flush();
    expect(line(v)).toBe(
      'No passkey was added for this host. Enter the recovery passphrase to show the password.'
    );
    expect(v.proof.type).toBe('password');
    expect(v.proof.getAttribute('aria-label')).toBe('Recovery passphrase');
    expect(document.activeElement).toBe(v.proof);
    // The only proof to type: no link to another.
    expect(v.useNext.isConnected).toBe(false);
    // An empty field sends nothing.
    v.prove.click();
    await flush();
    expect(reveal).not.toHaveBeenCalled();
    v.proof.value = 'the passphrase';
    v.prove.click();
    await flush();
    expect(reveal).toHaveBeenCalledWith({ current: 'the passphrase' });
    expect(v.password.value).toBe(SECRET);
    expect(v.password.type).toBe('text');
    // The row is gone and holds nothing; the eye hides and shows from here on.
    expect(v.proof.isConnected).toBe(false);
    expect(v.proof.value).toBe('');
    expect(line(v)).toBe('');
    v.eye.click();
    expect(v.password.type).toBe('password');
    expect(reveal).toHaveBeenCalledTimes(1);
    v.dispose();
  });

  it('keeps the row and says why after a wrong proof, and sends the proof on Enter', async () => {
    const reveal = jest
      .fn()
      .mockRejectedValueOnce(new VaultError(403, 'wrong recovery passphrase'))
      .mockResolvedValue(SECRET);
    const v = view(reveal, { passkey: noPasskey });
    v.eye.click();
    await flush();
    const enter = () => {
      const event = new KeyboardEvent('keydown', {
        key: 'Enter',
        bubbles: true,
        cancelable: true
      });
      v.proof.dispatchEvent(event);
      return event;
    };
    // Enter never reaches the dialog, whose default button is Close.
    const reachedDialog = jest.fn();
    v.node.addEventListener('keydown', reachedDialog);
    v.proof.value = 'a guess';
    expect(enter().defaultPrevented).toBe(true);
    await flush();
    expect(reachedDialog).not.toHaveBeenCalled();
    expect(line(v)).toBe(
      'The password was not shown: wrong recovery passphrase'
    );
    expect(v.password.type).toBe('password');
    expect(v.proof.isConnected).toBe(true);
    expect(v.proof.value).toBe('');
    expect(document.activeElement).toBe(v.proof);
    // A press on the eye while the row is open goes to the row, not to a passkey.
    v.eye.click();
    await flush();
    expect(reveal).toHaveBeenCalledTimes(1);
    v.proof.value = 'the passphrase';
    enter();
    await flush();
    expect(v.password.value).toBe(SECRET);
    v.dispose();
  });

  it('asks the typed proofs in their order: a code, the unlock password, the recovery passphrase', async () => {
    const reveal = jest.fn().mockResolvedValue(SECRET);
    const all = {
      passkey: noPasskey,
      typed: ['code', 'password', 'passphrase']
    };
    const v = view(reveal, all);
    v.eye.click();
    await flush();
    expect(line(v)).toBe(
      'No passkey was added for this host. Enter a code of the authenticator app to show the password.'
    );
    expect(v.proof.type).toBe('text');
    expect(v.proof.inputMode).toBe('numeric');
    expect(v.proof.getAttribute('aria-label')).toBe(
      'Code of the authenticator app'
    );
    expect(v.useNext.textContent).toBe('Use the unlock password');
    // Enter on Show and on the link stays with that button: the dialog, whose
    // default button is Close, never gets it.
    const reachedDialog = jest.fn();
    v.node.addEventListener('keydown', reachedDialog);
    for (const target of [v.prove, v.useNext]) {
      const event = new KeyboardEvent('keydown', {
        key: 'Enter',
        bubbles: true,
        cancelable: true
      });
      target.dispatchEvent(event);
      expect(event.defaultPrevented).toBe(false);
    }
    expect(reachedDialog).not.toHaveBeenCalled();
    v.proof.value = '123456';
    v.prove.click();
    await flush();
    expect(reveal).toHaveBeenLastCalledWith({ code: '123456' });
    v.dispose();

    // The link moves on one proof at a time, and what was typed is not kept.
    const other = view(reveal, all);
    other.eye.click();
    await flush();
    other.proof.value = '123';
    other.useNext.click();
    expect(line(other)).toBe(
      'No passkey was added for this host. Enter the unlock password to show the password.'
    );
    expect(other.proof.value).toBe('');
    expect(other.proof.type).toBe('password');
    expect(other.proof.getAttribute('aria-label')).toBe('Unlock password');
    expect(other.useNext.textContent).toBe('Use the recovery passphrase');
    other.proof.value = 'an everyday password';
    other.prove.click();
    await flush();
    expect(reveal).toHaveBeenLastCalledWith({
      password: 'an everyday password'
    });
    other.dispose();

    const last = view(reveal, all);
    last.eye.click();
    await flush();
    last.useNext.click();
    last.useNext.click();
    expect(line(last)).toBe(
      'No passkey was added for this host. Enter the recovery passphrase to show the password.'
    );
    // From the last proof the link goes back to the first: a proof passed over can
    // still be chosen.
    expect(last.useNext.textContent).toBe(
      'Use a code of the authenticator app'
    );
    last.proof.value = 'the passphrase';
    last.prove.click();
    await flush();
    expect(reveal).toHaveBeenLastCalledWith({ current: 'the passphrase' });
    last.dispose();
  });

  it('says why when the server refuses the passkey', async () => {
    const v = view(
      jest
        .fn()
        .mockRejectedValue(
          new VaultError(403, 'the passkey did not open the vault')
        )
    );
    v.eye.click();
    await flush();
    expect(v.password.type).toBe('password');
    expect(v.node.textContent).toContain(
      'The password was not shown: the passkey did not open the vault'
    );
    // The server's refusal of a passkey is an error, not a reason to ask another proof.
    expect(v.proof.isConnected).toBe(false);
    v.dispose();
  });

  it('lets Enter on the eye press it instead of the default dialog button', () => {
    const v = view(async () => SECRET);
    const reachedDialog = jest.fn();
    v.node.addEventListener('keydown', reachedDialog, true);
    v.eye.dispatchEvent(
      new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })
    );
    expect(reachedDialog).not.toHaveBeenCalled();
    v.dispose();
  });
});

describe('connectSettings', () => {
  function fakeSettings(values: Record<string, unknown>) {
    const listeners: Array<() => void> = [];
    const settings: any = {
      get: (key: string) => ({ composite: values[key] }),
      changed: { connect: (fn: () => void) => listeners.push(fn) }
    };
    return { settings, listeners };
  }

  it('docks the panel on the chosen side, now and when the side changes', () => {
    const values: Record<string, unknown> = { sidebar: 'right' };
    const { settings, listeners } = fakeSettings(values);
    const api = fakeApi();
    const dock = jest.fn();
    connectSettings(settings, dock, api);
    expect(dock).toHaveBeenLastCalledWith('right');
    values.sidebar = 'left';
    listeners.forEach(fn => fn());
    expect(dock).toHaveBeenLastCalledWith('left');
    // A change that leaves the side alone does not dock again: that collapses the
    // open panel.
    listeners.forEach(fn => fn());
    expect(dock).toHaveBeenCalledTimes(2);
    expect((api as any).setConfig).toBeUndefined();
  });

  it('reads the unlock duration the settings offer, in seconds', async () => {
    const values: Record<string, unknown> = {
      sidebar: 'right',
      unlockSeconds: 30
    };
    const { settings, listeners } = fakeSettings(values);
    const api = new VaultApi({ baseUrl: 'http://host/' } as any);
    const spy = jest.spyOn(ServerConnection, 'makeRequest').mockResolvedValue({
      ok: true,
      status: 200,
      text: async () => JSON.stringify(status())
    } as any);
    connectSettings(settings, jest.fn(), api);
    expect(api.unlockSeconds).toBe(30);
    await api.unlockRecovery('the passphrase', api.unlockSeconds);
    await api.unlockPassword('a password', '123456', api.unlockSeconds);
    await api.unlockPasskey('AAEC', 'CQkJ', api.unlockSeconds);
    await api.unlockPair(
      'a password',
      {
        cred_id: 'CQ',
        client_data: 'e30',
        authenticator_data: 'AAEC',
        signature: 'MEUC'
      },
      api.unlockSeconds
    );
    expect(spy).toHaveBeenCalledTimes(4);
    for (const call of spy.mock.calls) {
      expect(JSON.parse((call[1] as any).body).seconds).toBe(30);
    }
    // A value the schema does not offer falls back to its 5-minute default.
    values.unlockSeconds = 7200;
    listeners.forEach(fn => fn());
    expect(api.unlockSeconds).toBe(300);
    spy.mockRestore();
  });

  it('sends the setting with each unlock the panel starts', async () => {
    fakePasskey();
    mockAskSecret.mockResolvedValue({ accepted: true, value: 'the password' });
    answerDialogs({ 'Unlock vault': true }, '123456');
    const locked = status({ unlocked: false, remaining: null });
    const api = fakeApi({
      unlockSeconds: 30,
      status: jest.fn().mockResolvedValue(locked)
    });
    const panel = await panelWith(api);
    const press = async (label: string): Promise<void> => {
      button(panel, label).click();
      for (let i = 0; i < 4; i++) {
        await flush();
      }
    };

    await press('Unlock with passkey');
    expect(api.unlockPasskey).toHaveBeenCalledWith(
      'AAEC',
      'CQkJ',
      30,
      undefined
    );

    api.status.mockResolvedValue({
      ...locked,
      slots: [...locked.slots, { type: 'password', created: '' }],
      authenticator: { created: '' }
    });
    await panel.refresh();
    await press('Unlock with password');
    expect(api.unlockPassword).toHaveBeenCalledWith(
      'the password',
      '123456',
      30
    );

    noPrfBrowser();
    api.status.mockResolvedValue({
      ...locked,
      slots: [
        { type: 'recovery' },
        {
          type: 'password-passkey',
          cred_id: 'CQ',
          rp_id: HOST,
          origin: location.origin,
          label: 'Phone',
          created: ''
        }
      ]
    });
    await panel.refresh();
    await press('Unlock with password and passkey');
    expect(api.unlockPair).toHaveBeenCalledWith(
      'the password',
      ASSERTION,
      30,
      undefined
    );

    await press('Use recovery passphrase');
    expect(api.unlockRecovery).toHaveBeenCalledWith('the password', 30);
    panel.dispose();
  });

  it('redraws an open cog when the unlock duration setting changes', async () => {
    const values: Record<string, unknown> = {
      sidebar: 'right',
      unlockSeconds: 300
    };
    const { settings, listeners } = fakeSettings(values);
    const api = fakeApi({ unlockSeconds: 300 });
    const panel = await panelWith(api);
    (
      panel.node.querySelector(
        'button[title="Vault settings and security"]'
      ) as HTMLElement
    ).click();
    expect(text(panel)).toContain('Unlock duration5m');
    connectSettings(settings, jest.fn(), api, () => void panel.refresh());
    values.unlockSeconds = 30;
    listeners.forEach(fn => fn());
    await flush();
    expect(text(panel)).toContain('Unlock duration30s');
  });
});

it('rounds time left up to the minute, with seconds under one minute', () => {
  expect(formatRemaining(4 * 3600 - 0.5)).toBe('4h 0m');
  expect(formatRemaining(61)).toBe('2m');
  expect(formatRemaining(59.2)).toBe('60s');
});

it('shows the unlock duration in hours and minutes, a zero part left out', () => {
  expect([240, 90, 45, 1440].map(formatMinutes)).toEqual([
    '4h',
    '1h 30m',
    '45m',
    '24h'
  ]);
});

it('shows an unlock duration in seconds below a minute', () => {
  expect([30, 60, 300, 900, 1800].map(formatSeconds)).toEqual([
    '30s',
    '1m',
    '5m',
    '15m',
    '30m'
  ]);
});

it('describes an entry in its row tooltip, one line per field and time that is set', () => {
  const ago = (ms: number): string => new Date(Date.now() - ms).toISOString();
  const full = {
    ...ENTRIES[0],
    password: 'hunter2',
    used: ago(5 * 60_000),
    updated: ago(3 * 3_600_000),
    created: ago(4 * 86_400_000)
  };
  expect(entryTooltip(full).split('\n')).toEqual([
    'github/api',
    'Type: Password',
    'Username: me',
    'URL: https://github.com',
    'Category: infra',
    'Last used: 5m ago',
    'Updated: 3h ago',
    'Created: 4d ago'
  ]);
  const bare = {
    ...full,
    username: '',
    url: '',
    category: '',
    updated: '',
    used: undefined
  };
  expect(entryTooltip(bare).split('\n')).toEqual([
    'github/api',
    'Type: Password',
    'Last used: never',
    'Created: 4d ago'
  ]);
  // The type always shows, on the line after the name.
  expect(
    entryTooltip({ ...bare, type: 'cookies' as const }).split('\n')
  ).toEqual([
    'github/api',
    'Type: Web secret',
    'Last used: never',
    'Created: 4d ago'
  ]);
  for (const type of ['login', 'cookies'] as const) {
    const tip = entryTooltip({ ...full, type, created: '' });
    expect(tip).not.toContain('Created');
    expect(tip).not.toContain(full.password);
  }
});

// --------------------------------------------------------------------------- //
// Password and passkey: an unlock password with a passkey that has no PRF
// --------------------------------------------------------------------------- //

describe('Password and passkey', () => {
  const PAIR_SLOT = {
    type: 'password-passkey' as const,
    kdf: 'argon2id',
    cred_id: 'CQ',
    rp_id: 'localhost',
    origin: location.origin,
    label: 'Phone',
    created: '2026-11-02T10:00:00Z'
  };
  const APP_SLOT = {
    type: 'password' as const,
    kdf: 'argon2id',
    created: '2026-10-02T10:00:00Z'
  };
  const APP = { created: '2026-10-02T10:00:00Z' };
  const challengeBytes = (options: any) => Array.from(options.challenge);
  const CHALLENGE_BYTES = Array.from(new Uint8Array(b64urlToBuf(CHALLENGE)));
  const MAYBE_EXACTLY = new RegExp(`^${literally(MAYBE_ADDED)}$`);

  // clearAllMocks leaves the answers a test queued and did not use.
  beforeEach(() => {
    mockAskSecret.mockReset();
    mockLaunch.mockReset();
  });

  /**
   * Answer each dialog in turn: for a chooser the method to press, for a code dialog
   * `Submit:<code>`, else the label of the button to press; none left is Escape.
   */
  function pressInTurn(...answers: string[]): void {
    mockLaunch.mockImplementation(async (dialog: any) => {
      const answer = answers.shift();
      const body = dialog.options.body;
      if (typeof body === 'object' && body && 'chosen' in body) {
        body.chosen = answer ?? null;
        return { button: { accept: false } };
      }
      const [label, code] = (answer ?? '').split(':');
      if (code !== undefined) {
        body.code.value = code;
      }
      return {
        button: dialog.options.buttons.find((b: any) => b.label === label) ?? {
          accept: false
        }
      };
    });
  }

  const titles = () =>
    mockLaunch.mock.calls.map(([dialog]: any[]) => dialog.options.title);

  it('finds the slot only at the exact origin it was added at', () => {
    const slots: any[] = [
      { type: 'recovery' },
      { ...PAIR_SLOT, origin: 'https://lab.example.com' }
    ];
    expect(pairSlot(slots, 'https://lab.example.com')?.cred_id).toBe('CQ');
    expect(pairSlot(slots, 'https://lab.example.com:8443')).toBeUndefined();
    expect(
      pairSlot(
        [{ type: 'passkey', cred_id: 'CQ', origin: 'https://lab.example.com' }],
        'https://lab.example.com'
      )
    ).toBeUndefined();
  });

  describe('registration', () => {
    it('hands a passkey with no PRF on with its registration and the signature of its one get, both over the server challenge read before the naming click', async () => {
      const { create, get } = noPrfBrowser();
      pressInTurn('Create passkey', 'Confirm passkey', 'Continue');
      mockAskSecret.mockResolvedValueOnce({
        accepted: true,
        value: 'a long password'
      });
      const api = fakeApi();
      await registerWithProof(
        api,
        { current: 'recovery words' },
        'Phone',
        HOST
      );
      // The challenge, the naming click, create, the confirming click, get.
      const order = [
        api.challenge.mock.invocationCallOrder[0],
        mockLaunch.mock.invocationCallOrder[0],
        create.mock.invocationCallOrder[0],
        mockLaunch.mock.invocationCallOrder[1],
        get.mock.invocationCallOrder[0]
      ];
      expect(order).toEqual([...order].sort((a, b) => a - b));
      expect(api.challenge).toHaveBeenCalledTimes(1);
      expect(create).toHaveBeenCalledTimes(1);
      expect(get).toHaveBeenCalledTimes(1);
      expect(challengeBytes(create.mock.calls[0][0].publicKey)).toEqual(
        CHALLENGE_BYTES
      );
      expect(challengeBytes(get.mock.calls[0][0].publicKey)).toEqual(
        CHALLENGE_BYTES
      );
      // The server takes the public key from the registration, not from the page.
      const sent = api.addPair.mock.calls[0][0];
      expect(sent.registration).toEqual(REGISTRATION);
      expect(sent).not.toHaveProperty('public_key');
      expect(sent.assertion).toEqual(ASSERTION);
      expect(api.addPasskey).not.toHaveBeenCalled();
    });

    it('asks one challenge at a PRF registration and sends no registration; an assertion proof asks none and is sent with the slot', async () => {
      fakePasskey();
      const create = jest
        .fn()
        .mockResolvedValue({ rawId: new Uint8Array([9]).buffer });
      Object.assign(navigator.credentials, { create });
      pressInTurn('Create passkey', 'Confirm passkey');
      const api = fakeApi();
      expect(await registerWithProof(api, { current: 'pw' }, '', HOST)).toBe(
        'passkey'
      );
      expect(api.challenge).toHaveBeenCalledTimes(1);
      expect(challengeBytes(create.mock.calls[0][0].publicKey)).toEqual(
        CHALLENGE_BYTES
      );
      expect(Object.keys(api.addPasskey.mock.calls[0][0]).sort()).toEqual([
        'cred_id',
        'label',
        'prf',
        'prf_salt',
        'rp_id'
      ]);
      api.challenge.mockClear();
      mockLaunch.mockReset();
      pressInTurn('Create passkey', 'Confirm passkey');
      await registerWithProof(api, { assertion: ASSERTION }, '', HOST);
      expect(api.challenge).not.toHaveBeenCalled();
      expect(challengeBytes(create.mock.calls[1][0].publicKey)).not.toEqual(
        CHALLENGE_BYTES
      );
      expect(api.addPasskey.mock.calls[1][1]).toEqual({ assertion: ASSERTION });
    });

    it('reports the passkey unused when the rest of the flow stops', async () => {
      noPrfBrowser();
      await expect(
        registerPasskey(
          fakeApi(),
          'x',
          async () => true,
          { current: 'pw' },
          HOST,
          jest
            .fn()
            .mockRejectedValue(
              new VaultError(0, 'adding the passkey was declined')
            ),
          CHALLENGE
        )
      ).rejects.toThrow(unused('adding the passkey was declined'));
    });

    it.each<[string, VaultError, RegExp]>([
      [
        'a refusal',
        new VaultError(403, 'the passkey check failed or expired - try again'),
        unused('the passkey check failed or expired - try again')
      ],
      ['a lost answer', new NoAnswer(), MAYBE_EXACTLY],
      [
        'a 5xx answer',
        new VaultError(500, 'vault password-passkey failed: OSError'),
        MAYBE_EXACTLY
      ]
    ])(
      'reports %s of the last request as unused only for a 4xx answer',
      async (_what, failure, said) => {
        noPrfBrowser();
        pressInTurn('Create passkey', 'Confirm passkey', 'Continue');
        mockAskSecret.mockResolvedValueOnce({
          accepted: true,
          value: 'a long password'
        });
        const api = fakeApi({ addPair: jest.fn().mockRejectedValue(failure) });
        await expect(
          registerWithProof(api, { current: 'recovery words' }, 'Phone', HOST)
        ).rejects.toThrow(said);
      }
    );

    it('runs the offer, a new unlock password in two fields and one request, under one title, with one create and one get', async () => {
      const { create, get } = noPrfBrowser();
      pressInTurn('Create passkey', 'Confirm passkey', 'Continue');
      mockAskSecret.mockResolvedValueOnce({
        accepted: true,
        value: 'a long password'
      });
      const api = fakeApi();
      // The type of the slot stored, so the panel and the CLI name the method.
      expect(
        await registerWithProof(
          api,
          { current: 'recovery words' },
          'Phone',
          HOST
        )
      ).toBe('password-passkey');
      expect(titles()).toEqual([
        'Name the new passkey',
        'Confirm the new passkey',
        'Add password and passkey'
      ]);
      const offer = mockLaunch.mock.calls[2][0].options;
      expect(offer.body).toBe(
        'No PRF: the passkey cannot hold the vault key. A new unlock password decrypts the vault and the server checks the passkey; a copy of the vault opens with the password alone.'
      );
      expect(offer.buttons.map((b: any) => b.label)).toEqual([
        'Decline',
        'Continue'
      ]);
      expect(mockAskSecret).toHaveBeenCalledWith(
        'Enter the new unlock password, at least 12 characters',
        2,
        'Add password and passkey',
        { minLength: 12 }
      );
      expect(create).toHaveBeenCalledTimes(1);
      expect(get).toHaveBeenCalledTimes(1);
      expect(api.addPair).toHaveBeenCalledWith(
        {
          password: 'a long password',
          cred_id: 'CQ',
          rp_id: HOST,
          registration: REGISTRATION,
          label: 'Phone',
          assertion: ASSERTION
        },
        { current: 'recovery words' }
      );
      expect(api.addPasskey).not.toHaveBeenCalled();
    });

    it.each<[string, string[], { accepted: boolean; value: string | null }]>([
      ['Decline', ['Decline'], { accepted: true, value: 'a long password' }],
      ['a cancelled password', ['Continue'], { accepted: false, value: null }]
    ])('sends nothing on %s', async (_what, offer, typed) => {
      noPrfBrowser();
      pressInTurn('Create passkey', 'Confirm passkey', ...offer);
      mockAskSecret.mockResolvedValueOnce(typed);
      const api = fakeApi();
      await expect(
        registerWithProof(api, { current: 'recovery words' }, 'Phone', HOST)
      ).rejects.toThrow(unused(NO_PRF));
      expect(api.addPair).not.toHaveBeenCalled();
      expect(api.addPasskey).not.toHaveBeenCalled();
    });

    it('asks a code again before the last request, because the first one has expired; a passphrase is not asked again', async () => {
      noPrfBrowser();
      const withApp = status({
        slots: [{ type: 'recovery' }, APP_SLOT],
        authenticator: APP
      });
      pressInTurn(
        'Create passkey',
        'Confirm passkey',
        'Continue',
        'Submit:222222'
      );
      mockAskSecret.mockResolvedValueOnce({
        accepted: true,
        value: 'a long password'
      });
      const api = fakeApi({ status: jest.fn().mockResolvedValue(withApp) });
      await registerWithProof(api, { code: '111111' }, 'Phone', HOST);
      expect(titles()[3]).toBe('Add password and passkey');
      expect(api.addPair.mock.calls[0][1]).toEqual({ code: '222222' });
      // With the recovery passphrase, the last request takes the same proof.
      mockLaunch.mockReset();
      pressInTurn('Create passkey', 'Confirm passkey', 'Continue');
      mockAskSecret.mockResolvedValueOnce({
        accepted: true,
        value: 'a long password'
      });
      await registerWithProof(
        api,
        { current: 'recovery words' },
        'Phone',
        HOST
      );
      expect(mockLaunch).toHaveBeenCalledTimes(3);
      expect(api.addPair.mock.calls[1][1]).toEqual({
        current: 'recovery words'
      });
    });

    it('refuses before any dialog when the vault has the method already', async () => {
      noPrfBrowser();
      pressInTurn('Create passkey', 'Confirm passkey');
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValue(
            status({ slots: [{ type: 'recovery' }, PAIR_SLOT] })
          )
      });
      await expect(
        registerWithProof(api, { current: 'recovery words' }, 'Phone', HOST)
      ).rejects.toThrow(
        unused('Password and passkey already added - remove it first')
      );
      expect(titles()).toEqual([
        'Name the new passkey',
        'Confirm the new passkey'
      ]);
      expect(mockAskSecret).not.toHaveBeenCalled();
      expect(api.addPair).not.toHaveBeenCalled();
    });
  });

  describe('the proof', () => {
    /** An unlocked vault with a PRF passkey for HOST, the pair here and the app pair. */
    const all = () =>
      status({
        slots: [...status().slots, PAIR_SLOT, APP_SLOT],
        authenticator: APP
      });

    /** A first passkey request that gives no PRF, then `then` for the pair's. */
    function prfGivesNothing(then: () => Promise<any>): jest.Mock {
      const get = jest
        .fn()
        .mockResolvedValueOnce({
          rawId: new Uint8Array([0, 1, 2]).buffer,
          getClientExtensionResults: () => ({})
        })
        .mockImplementationOnce(then);
      Object.defineProperty(navigator, 'credentials', {
        value: { get },
        configurable: true
      });
      return get;
    }

    it('asks the passkey of Password and passkey after a PRF passkey that gave nothing, before a code', async () => {
      const get = prfGivesNothing(async () => signed());
      pressInTurn('Use passkey');
      const api = fakeApi();
      const proof = await askProof(api, all(), HOST, 'Add passkey', true);
      expect(proof).toEqual({ assertion: ASSERTION });
      const dialog = mockLaunch.mock.calls[0][0].options;
      expect(dialog.title).toBe('Add passkey');
      expect(dialog.body).toBe(
        'This passkey cannot unlock the vault - confirm with the passkey of Password and passkey instead.'
      );
      expect(dialog.buttons.map((b: any) => b.label)).toEqual([
        undefined,
        'Use another proof',
        'Use passkey'
      ]);
      // The challenge is read before the click that the passkey request follows.
      expect(api.challenge.mock.invocationCallOrder[0]).toBeLessThan(
        mockLaunch.mock.invocationCallOrder[0]
      );
      const options = get.mock.calls[1][0].publicKey;
      expect(options.extensions).toBeUndefined();
      expect(options.rpId).toBe('localhost');
      expect(options.userVerification).toBe('required');
      expect(
        Array.from(new Uint8Array(options.allowCredentials[0].id))
      ).toEqual([9]);
      expect(challengeBytes(options)).toEqual(CHALLENGE_BYTES);
    });

    it('asks the passkey of Password and passkey on a vault with no PRF passkey for this hostname', async () => {
      const { get } = noPrfBrowser();
      pressInTurn('Use passkey');
      const proof = await askProof(
        fakeApi(),
        status({ slots: [{ type: 'recovery' }, PAIR_SLOT] }),
        HOST,
        'Add passkey',
        true
      );
      expect(proof).toEqual({ assertion: ASSERTION });
      expect(mockLaunch.mock.calls[0][0].options.body).toBe(
        'Confirm with the passkey of Password and passkey.'
      );
      // The one passkey request is the pair's: no PRF request comes before it.
      expect(get).toHaveBeenCalledTimes(1);
      expect(get.mock.calls[0][0].publicKey.extensions).toBeUndefined();
    });

    it('moves on to the code with Use another proof, and after a dismissed prompt', async () => {
      prfGivesNothing(async () => signed());
      pressInTurn('Use another proof', 'Submit:123456');
      expect(
        await askProof(fakeApi(), all(), HOST, 'Add passkey', true)
      ).toEqual({ code: '123456' });
      prfGivesNothing(async () => {
        throw new DOMException('x', 'NotAllowedError');
      });
      mockLaunch.mockReset();
      pressInTurn('Use passkey', 'Submit:654321');
      expect(
        await askProof(fakeApi(), all(), HOST, 'Add passkey', true)
      ).toEqual({ code: '654321' });
      expect(mockLaunch.mock.calls[1][0].options.body.node.textContent).toBe(
        'No passkey answered - enter a code of the authenticator app instead'
      );
    });

    it('is not offered for a rotation, on a locked vault, or at another origin', async () => {
      for (const [s, code] of [
        [all(), false],
        [{ ...all(), unlocked: false }, true],
        [
          status({
            slots: [
              { type: 'recovery' },
              { ...PAIR_SLOT, origin: 'https://elsewhere' }
            ]
          }),
          true
        ]
      ] as [IStatus, boolean][]) {
        prfGivesNothing(async () => signed());
        mockLaunch.mockReset();
        mockAskSecret.mockResolvedValueOnce({ accepted: false, value: null });
        const api = fakeApi();
        await askProof(api, s, HOST, 'Rotate data key', code);
        expect(api.challenge).not.toHaveBeenCalled();
        expect(titles()).not.toContain('Rotate data key');
      }
    });
  });

  describe('unlock', () => {
    const lockedWith = (slots: any[]) =>
      status({ unlocked: false, remaining: null, slots });

    it('offers it in the chooser only when the vault has it, and asks the password, then the passkey', async () => {
      const { get } = noPrfBrowser();
      pressInTurn('pair');
      mockAskSecret.mockResolvedValueOnce({ accepted: true, value: 'pw' });
      const api = fakeApi();
      await unlockWithChoice(
        api,
        lockedWith([{ type: 'recovery' }, PAIR_SLOT]),
        HOST
      );
      const body = mockLaunch.mock.calls[0][0].options.body.node;
      expect(methodNames(body)).toEqual([
        'Passkey',
        'Password and authenticator app',
        'Password and passkey',
        'Recovery passphrase'
      ]);
      expect(
        (body.querySelector('[data-method="pair"]') as HTMLButtonElement)
          .disabled
      ).toBe(false);
      expect(mockAskSecret).toHaveBeenCalledWith(
        'Enter the unlock password',
        1,
        'Unlock vault'
      );
      // The chooser is the one dialog: no Use passkey dialog follows the password.
      expect(titles()).toEqual(['Unlock vault']);
      expect(get).toHaveBeenCalledTimes(1);
      expect(get.mock.calls[0][0].publicKey.extensions).toBeUndefined();
      expect(api.unlockPair).toHaveBeenCalledWith(
        'pw',
        ASSERTION,
        null,
        undefined
      );
      expect(api.unlockPassword).not.toHaveBeenCalled();
      // A vault without the method sees the chooser it saw before.
      mockLaunch.mockReset();
      pressInTurn();
      await expect(
        unlockWithChoice(api, lockedWith([{ type: 'recovery' }]), HOST)
      ).rejects.toThrow('the unlock was cancelled');
      expect(
        methodNames(mockLaunch.mock.calls[0][0].options.body.node)
      ).toEqual([
        'Passkey',
        'Password and authenticator app',
        'Recovery passphrase'
      ]);
    });

    it('reads the challenge before the password dialog, makes no network read between its Submit and the passkey request, and the passkey signs it', async () => {
      const { get } = noPrfBrowser();
      mockAskSecret.mockResolvedValueOnce({ accepted: true, value: 'pw' });
      const api = fakeApi();
      expect(await unlockWithPair(api, PAIR_SLOT as ISlot)).toBe(true);
      // The password dialog's Submit is the click the passkey request follows, so
      // there is no dialog of its own, and a network read in between can lose the click.
      expect(mockLaunch).not.toHaveBeenCalled();
      const asked = mockAskSecret.mock.invocationCallOrder[0];
      const prompted = get.mock.invocationCallOrder[0];
      expect(api.challenge.mock.invocationCallOrder[0]).toBeLessThan(asked);
      const reads: number[] = [];
      for (const m of Object.values(api)) {
        if (jest.isMockFunction(m)) {
          reads.push(...m.mock.invocationCallOrder);
        }
      }
      expect(reads.filter(at => at > asked && at < prompted)).toEqual([]);
      expect(challengeBytes(get.mock.calls[0][0].publicKey)).toEqual(
        CHALLENGE_BYTES
      );
      expect(api.unlockPair).toHaveBeenCalledWith(
        'pw',
        ASSERTION,
        null,
        undefined
      );
      expect(api.unlockPair.mock.invocationCallOrder[0]).toBeGreaterThan(
        prompted
      );
    });

    it('names the address when the method was added at another one', async () => {
      pressInTurn();
      await expect(
        unlockWithChoice(
          fakeApi(),
          lockedWith([
            { type: 'recovery' },
            { ...PAIR_SLOT, origin: 'https://lab.example.com:8443' }
          ]),
          HOST
        )
      ).rejects.toThrow('the unlock was cancelled');
      const choice =
        mockLaunch.mock.calls[0][0].options.body.node.querySelector(
          '[data-method="pair"]'
        ) as HTMLButtonElement;
      expect(choice.disabled).toBe(true);
      expect(choice.textContent).toBe(
        'Password and passkeyNo passkey was added for this address.'
      );
    });

    it('sends nothing when the password dialog is cancelled or the passkey prompt dismissed', async () => {
      const { get } = noPrfBrowser();
      const api = fakeApi();
      const s = lockedWith([{ type: 'recovery' }, PAIR_SLOT]);
      pressInTurn('pair');
      mockAskSecret.mockResolvedValueOnce({ accepted: false, value: null });
      await expect(unlockWithChoice(api, s, HOST)).rejects.toThrow(
        'the unlock was cancelled'
      );
      expect(get).not.toHaveBeenCalled();
      mockLaunch.mockReset();
      pressInTurn('pair');
      mockAskSecret.mockResolvedValueOnce({ accepted: true, value: 'pw' });
      get.mockRejectedValueOnce(new DOMException('x', 'NotAllowedError'));
      const fail = jest.fn();
      await expect(unlockWithChoice(api, s, HOST, fail)).rejects.toThrow('x');
      expect(get).toHaveBeenCalledTimes(1);
      expect(api.unlockPair).not.toHaveBeenCalled();
      // Only a refusal of the server is said in the page; a dismissal is the user's.
      expect(fail).not.toHaveBeenCalled();
    });
  });

  describe('the panel', () => {
    const UNLOCK_PAIR = 'Unlock with password and passkey';
    const locked = (slots: any[]) =>
      status({ unlocked: false, remaining: null, slots });

    it('unlocks from the locked view: the main button and no hint where no PRF passkey is here', async () => {
      noPrfBrowser();
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValue(locked([{ type: 'recovery' }, PAIR_SLOT]))
      });
      const panel = await panelWith(api);
      expect(button(panel, UNLOCK_PAIR).classList).toContain('jp-mod-accept');
      expect(text(panel)).not.toContain('No passkey configured');
      mockAskSecret.mockResolvedValueOnce({ accepted: true, value: 'pw' });
      button(panel, UNLOCK_PAIR).click();
      for (let i = 0; i < 4; i++) {
        await flush();
      }
      expect(api.unlockPair).toHaveBeenCalledWith(
        'pw',
        ASSERTION,
        null,
        undefined
      );
      panel.dispose();
      // Beside a PRF passkey for this hostname it is the second way in.
      api.status.mockResolvedValue(locked([...status().slots, PAIR_SLOT]));
      const other = await panelWith(api);
      expect(button(other, UNLOCK_PAIR).classList).not.toContain(
        'jp-mod-accept'
      );
      // At another address there is no button, and the hint says so.
      api.status.mockResolvedValue(
        locked([{ type: 'recovery' }, { ...PAIR_SLOT, origin: 'https://x' }])
      );
      await other.refresh();
      expect(() => button(other, UNLOCK_PAIR)).toThrow();
      expect(text(other)).toContain('No passkey configured');
      // ACC-PANEL-226: with the app pair as well, Unlock with password stays beside it.
      api.status.mockResolvedValue(
        locked([{ type: 'recovery' }, APP_SLOT, PAIR_SLOT])
      );
      await other.refresh();
      expect(button(other, UNLOCK_PAIR)).toBeTruthy();
      expect(button(other, 'Unlock with password')).toBeTruthy();
    });

    it('a press on a stale locked view whose vault has opened asks for nothing', async () => {
      const get = fakePasskey();
      const stale = locked([
        { type: 'recovery' },
        ...status().slots.slice(1),
        APP_SLOT,
        PAIR_SLOT
      ]);
      const api = fakeApi({
        status: jest.fn().mockResolvedValue({ ...stale, authenticator: APP })
      });
      const panel = await panelWith(api);

      const press = async (label: string): Promise<void> => {
        // Draw the locked view, then open the vault on the server behind it.
        api.status.mockResolvedValue({ ...stale, authenticator: APP });
        await panel.refresh();
        api.status.mockResolvedValue(status());
        button(panel, label).click();
        for (let i = 0; i < 4; i++) {
          await flush();
        }
      };

      await press('Unlock with passkey');
      expect(get).not.toHaveBeenCalled();
      expect(api.unlockPasskey).not.toHaveBeenCalled();
      await press('Unlock with password');
      await press('Unlock with password and passkey');
      await press('Use recovery passphrase');
      expect(mockAskSecret).not.toHaveBeenCalled();
      expect(api.unlockPassword).not.toHaveBeenCalled();
      expect(api.unlockPair).not.toHaveBeenCalled();
      expect(api.unlockRecovery).not.toHaveBeenCalled();
      expect(api.challenge).not.toHaveBeenCalled();
    });

    it('names the address where Password and passkey was added at another port of this host', async () => {
      const there = `https://${HOST}:8443`;
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValue(
            locked([
              { type: 'recovery' },
              { ...PAIR_SLOT, rp_id: HOST, origin: there }
            ])
          )
      });
      const panel = await panelWith(api);
      expect(() => button(panel, UNLOCK_PAIR)).toThrow();
      expect(
        Array.from(
          panel.node.querySelectorAll('.jp-PasskeyVaultPanel-hint'),
          hint => hint.textContent
        )
      ).toEqual([
        `Password and passkey added at ${there} - open JupyterLab there`
      ]);
      expect(button(panel, 'Use recovery passphrase')).toBeTruthy();
      panel.dispose();
      // At another hostname this tab's host has no slot of any kind: the advice stays.
      api.status.mockResolvedValue(
        locked([
          { type: 'recovery' },
          {
            ...PAIR_SLOT,
            rp_id: 'other.example',
            origin: 'https://other.example'
          }
        ])
      );
      const other = await panelWith(api);
      expect(text(other)).toContain('No passkey configured');
    });

    it('reads Password and passkey added when the passkey added in the cog view has no PRF, and Passkey added for one with a PRF', async () => {
      noPrfBrowser();
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValue(status({ slots: [{ type: 'recovery' }] }))
      });
      const panel = await panelWith(api);
      (
        panel.node.querySelector(
          'button[title="Vault settings and security"]'
        ) as HTMLElement
      ).click();
      // The recovery passphrase as the proof, then the new unlock password.
      mockAskSecret
        .mockResolvedValueOnce({ accepted: true, value: 'recovery words' })
        .mockResolvedValueOnce({ accepted: true, value: 'a long password' });
      pressInTurn('Create passkey', 'Confirm passkey', 'Continue');
      addMethod(panel, 'passkey');
      for (let i = 0; i < 6; i++) {
        await flush();
      }
      expect(api.addPair).toHaveBeenCalledTimes(1);
      expect(lines(panel)).toEqual([]);
      expect(successes()).toEqual(['Password and passkey added']);
      expect(toasts()).toEqual([]);
      // A passkey with a PRF.
      fakePasskey();
      Object.assign(navigator.credentials, {
        create: jest
          .fn()
          .mockResolvedValue({ rawId: new Uint8Array([9]).buffer })
      });
      mockAskSecret.mockResolvedValueOnce({
        accepted: true,
        value: 'recovery words'
      });
      pressInTurn('Create passkey', 'Confirm passkey');
      addMethod(panel, 'passkey');
      for (let i = 0; i < 6; i++) {
        await flush();
      }
      expect(api.addPasskey).toHaveBeenCalledTimes(1);
      expect(lines(panel)).toEqual([]);
      expect(successes()).toEqual([
        'Password and passkey added',
        'Passkey added'
      ]);
    });

    it.each<[string, VaultError, string]>([
      [
        'a wrong password',
        new VaultError(400, 'wrong unlock password'),
        'Wrong unlock password.'
      ],
      [
        'a challenge that expired while the password dialog was open',
        new VaultError(403, 'the passkey check failed or expired - try again'),
        'The passkey check failed or expired - try again.'
      ]
    ])(
      '%s: a notification, and the vault stays locked',
      async (_what, refusal, said) => {
        const { get } = noPrfBrowser();
        const api = fakeApi({
          status: jest
            .fn()
            .mockResolvedValue(locked([{ type: 'recovery' }, PAIR_SLOT])),
          unlockPair: jest.fn().mockRejectedValue(refusal)
        });
        const panel = await panelWith(api);
        mockAskSecret.mockResolvedValueOnce({ accepted: true, value: 'wrong' });
        button(panel, UNLOCK_PAIR).click();
        for (let i = 0; i < 4; i++) {
          await flush();
        }
        // The passkey was asked, and the server's refusal is a notification.
        expect(get).toHaveBeenCalledTimes(1);
        expect(lines(panel)).toEqual([]);
        expect(toasts()).toEqual([['error', said]]);
        expect(text(panel)).toContain('Locked');
      }
    );

    it('lists one row in the cog view with a two-step Remove, and the eye proves with the passkey', async () => {
      const { get } = noPrfBrowser();
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValue(
            status({ slots: [{ type: 'recovery' }, PAIR_SLOT] })
          )
      });
      const panel = await panelWith(api);
      (
        panel.node.querySelector(
          'button[title="Vault settings and security"]'
        ) as HTMLElement
      ).click();
      const row = panel.node.querySelector(
        '[data-method="pair"]'
      ) as HTMLElement;
      expect(row.textContent).toBe(
        'Password and passkeyAdded 2026-11-02 10:00 UTC Remove'
      );
      const remove = () =>
        panel.node.querySelector(
          '[data-focus-key="pair"]'
        ) as HTMLButtonElement;
      const now = jest.spyOn(Date, 'now').mockReturnValue(1000);
      remove().click();
      now.mockReturnValue(1000 + ARM_DELAY_MS);
      remove().click();
      now.mockRestore();
      await flush();
      expect(api.removePasskey).toHaveBeenCalledWith('CQ');
      expect(lines(panel)).toEqual([]);
      expect(successes()).toEqual(['Password and passkey removed']);
      // At another address the row says where it was added.
      api.status.mockResolvedValue(
        status({
          slots: [
            { type: 'recovery' },
            { ...PAIR_SLOT, origin: 'https://lab.example.com:8443' }
          ]
        })
      );
      await panel.refresh();
      expect(
        (panel.node.querySelector('[data-method="pair"]') as HTMLElement)
          .textContent
      ).toContain('on https://lab.example.com:8443');
      // The eye: no PRF passkey here, so the passkey of the pair signs a challenge.
      api.status.mockResolvedValue(
        status({ slots: [{ type: 'recovery' }, PAIR_SLOT] })
      );
      await panel.refresh();
      (panel as any)._view = 'main';
      (panel as any)._render();
      let how: any;
      mockViewEntry.mockImplementation(async (_entry: any, h: any) => {
        how = h;
        return null;
      });
      (
        panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
      ).click();
      await flush();
      expect(await how.passkey()).toEqual({ assertion: ASSERTION });
      expect(api.challenge).toHaveBeenCalledTimes(1);
      expect(challengeBytes(get.mock.calls[0][0].publicKey)).toEqual(
        CHALLENGE_BYTES
      );
      // The password alone of this method is not among the typed proofs.
      expect(how.typed).toEqual(['passphrase']);
    });

    it('the eye asks a PRF passkey of this hostname before the passkey of the pair', async () => {
      const get = fakePasskey();
      mockViewEntry.mockResolvedValue(null);
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValue(status({ slots: [...status().slots, PAIR_SLOT] }))
      });
      const panel = await panelWith(api);
      (
        panel.node.querySelector('.jp-PasskeyVaultPanel-rowLine') as HTMLElement
      ).click();
      await flush();
      const how = mockViewEntry.mock.calls[0][1];
      expect(await how.passkey()).toEqual({ cred_id: 'AAEC', prf: 'CQkJ' });
      expect(api.challenge).not.toHaveBeenCalled();
      expect(get).toHaveBeenCalledTimes(1);
      expect(get.mock.calls[0][0].publicKey.rpId).toBe(HOST);
    });

    it('adds no button to the Add unlock method chooser', async () => {
      const api = fakeApi({
        status: jest
          .fn()
          .mockResolvedValue(
            status({ slots: [{ type: 'recovery' }, PAIR_SLOT] })
          )
      });
      const panel = await panelWith(api);
      (
        panel.node.querySelector(
          'button[title="Vault settings and security"]'
        ) as HTMLElement
      ).click();
      mockChoose.mockResolvedValueOnce(null);
      button(panel, 'Add unlock method').click();
      expect(Object.keys(mockChoose.mock.calls[0][0])).toEqual([
        'passkey',
        'mfa'
      ]);
    });
  });
});
