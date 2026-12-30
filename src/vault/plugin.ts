import {
  JupyterFrontEnd,
  JupyterFrontEndPlugin
} from '@jupyterlab/application';

import { Notification } from '@jupyterlab/apputils';

import { ISettingRegistry } from '@jupyterlab/settingregistry';

import { ITranslator } from '@jupyterlab/translation';

import { requestAPI } from '../request';

import { setTranslator, trans } from '../trans';

// eslint-disable-next-line jupyter/prefer-lazy-imports -- activate() constructs VaultApi at once
import { IStatus, VaultApi, VaultError } from './api';

// eslint-disable-next-line jupyter/prefer-lazy-imports -- activate() needs the panel class at once
import { raiseSuccessToast, REFRESH_MS, VaultPanel } from './panel';

const VAULT_PLUGIN_ID = '@stellarshenson/jupyterlab-vault-extension:vault';
const UNLOCK_COMMAND = 'passkey:vault-unlock';
export const REGISTER_COMMAND = 'passkey:vault-register';
export const SETUP_COMMAND = 'passkey:vault-setup';
const PANEL_RANK = 900;

/** The unlock durations schema/vault.json offers, in seconds, and its default. */
const UNLOCK_SECONDS = [30, 60, 300, 900, 1800];
const DEFAULT_UNLOCK_SECONDS = 300;

export type Side = 'left' | 'right';

/** The panel's unlock duration: the setting when the schema offers it, else the default. */
function unlockSecondsOf(settings: ISettingRegistry.ISettings): number {
  const value = settings.get('unlockSeconds').composite as number;
  return UNLOCK_SECONDS.includes(value) ? value : DEFAULT_UNLOCK_SECONDS;
}

/**
 * Move the panel to the chosen sidebar now and on every change, and carry the unlock
 * duration from the settings to the panel's unlock requests. A change redraws the
 * panel through `redraw`, so an open cog shows the duration now in effect. The rest
 * of the vault's policy - the reveal window, the shortest unlock password and the
 * rotation period - lives in the server's configuration file, so the page has none of
 * it to send.
 */
export function connectSettings(
  settings: ISettingRegistry.ISettings,
  dock: (side: Side) => void,
  api: VaultApi,
  redraw?: () => void
): void {
  let docked: Side | null = null;
  const apply = (): void => {
    api.unlockSeconds = unlockSecondsOf(settings);
    const side =
      settings.get('sidebar').composite === 'left' ? 'left' : 'right';
    // Only on a change of side: docking again collapses the open panel.
    if (side !== docked) {
      docked = side;
      dock(side);
    }
  };
  apply();
  settings.changed.connect(() => {
    apply();
    redraw?.();
  });
}

/**
 * Run a vault step for a CLI that raised a notification, and answer it through the
 * result relay it waits on: `ok`, or the reason as one line. The PRF never goes
 * into that relay - the page sends it straight to the vault endpoint. With
 * `seenInStatus`, a success is not posted: the CLI reads it in vault status, which
 * can end its wait before a post arrives, and nothing would collect that post. A
 * registration's step resolves to the type of the slot it stored, which `ok` carries
 * as `method`, so the CLI names the method.
 */
async function answerCli(
  app: JupyterFrontEnd,
  nonce: string | undefined,
  step: () => Promise<unknown>,
  panel: VaultPanel,
  seenInStatus = false
): Promise<void> {
  const { describeFailure } = await import('./webauthn');
  let body: Record<string, unknown>;
  try {
    const stored = await step();
    body =
      typeof stored === 'string' ? { ok: true, method: stored } : { ok: true };
    panel.clearLine();
  } catch (e) {
    body = { ok: false, error: describeFailure(e) };
  }
  if (nonce && !(seenInStatus && body.ok)) {
    await requestAPI<void>('result', app.serviceManager.serverSettings, {
      method: 'POST',
      body: JSON.stringify({ nonce, ...body })
    });
  }
  await panel.refresh();
}

/**
 * The ms left of the wait `n` names in its data, Infinity when it names none. With no
 * `now`, the server's clock in seconds, or no raise time, the wait runs from when this
 * tab showed the notification.
 */
function waitLeft(n: Notification.INotification, now?: number): number {
  const { seconds, raised } = (n.options.data ?? {}) as {
    seconds?: unknown;
    raised?: unknown;
  };
  if (typeof seconds !== 'number') {
    return Infinity;
  }
  const age =
    typeof raised === 'number' && typeof now === 'number'
      ? (now - raised) * 1000
      : Date.now() - n.createdAt;
  return seconds * 1000 - age;
}

/**
 * Dismiss the vault notifications in this tab that nothing waits for, and say whether
 * one is left. An unlock notification goes when `status` shows the vault unlocked, and
 * a set-up one when it shows a vault, with its read begun at `since`, after the
 * notification came: a read begun earlier can predate the lock that raised it. One
 * that names a wait in its data goes when that wait has run out, whatever command it
 * names; the CLI writes both into the notification's data (`_trigger` in cli.py). The
 * wait runs from the raise time in that data on the server's clock, which `status`
 * carries: a tab can show a notification late, as after a wake, and a browser clock
 * can differ from the server's. One with no raise time, or a read with no server
 * time, measures it from when this tab showed the notification. A call with no
 * status leaves one with a raise time to the next read.
 */
export function dismissStale(status: IStatus | null, since = 0): boolean {
  let left = false;
  for (const n of Notification.manager.notifications) {
    const data = (n.options.data ?? {}) as {
      command?: unknown;
      seconds?: unknown;
      raised?: unknown;
    };
    let reached: boolean | undefined;
    if (data.command === UNLOCK_COMMAND) {
      reached = status?.unlocked;
    } else if (data.command === SETUP_COMMAND) {
      reached = status?.initialized;
    } else if (typeof data.seconds !== 'number') {
      continue;
    }
    const over =
      (status !== null || typeof data.raised !== 'number') &&
      waitLeft(n, status?.now) <= 0;
    if (over || (reached && since > n.createdAt)) {
      Notification.dismiss(n.id);
    } else {
      left = true;
    }
  }
  return left;
}

export const vaultPlugin: JupyterFrontEndPlugin<void> = {
  id: VAULT_PLUGIN_ID,
  description:
    'A password vault the Jupyter server keeps, unlocked by passkey, password and code, or recovery passphrase',
  autoStart: true,
  optional: [ISettingRegistry, ITranslator],
  activate: async (
    app: JupyterFrontEnd,
    settingRegistry: ISettingRegistry | null,
    translator: ITranslator | null
  ) => {
    const {
      askProof,
      registerWithProof,
      sentence,
      setupVault,
      unlockWithChoice
    } = await import('./dialogs');
    const {
      describeFailure,
      ipAddressAdvice,
      isIpAddress,
      matchingSlots,
      passkeyPrf,
      shareUnlock
    } = await import('./webauthn');
    setTranslator(translator);
    const api = new VaultApi(app.serviceManager.serverSettings);
    // Schema default until the settings load; it is read again on every change.
    api.unlockSeconds = DEFAULT_UNLOCK_SECONDS;
    // While a vault exists, or a vault notification that names a wait is in this tab,
    // the state is read every REFRESH_MS, with the panel hidden too: a row goes once
    // its wait has run out, whatever command it names, and an unlock by any route
    // raises its toast. A hidden tab reads when it is shown again, as the panel's own
    // poll does.
    let timer: number | null = null;
    // The unlocked value of the last read, from the panel's poll or the timer's: the
    // two share it, so one locked -> unlocked change gives one toast.
    let wasUnlocked: boolean | null = null;
    // Whether the last read found a vault, which keeps the timer reading as long as
    // one exists.
    let hasVault = false;
    // Reads when the earliest wait of a notification ends, if that is before the next
    // poll.
    let endTimer: number | undefined;
    // The server's clock minus this browser's at the last read, in ms.
    let ahead: number | null = null;
    const watch = (status: IStatus | null = null, since = 0): void => {
      if (status) {
        if (wasUnlocked === false && status.unlocked) {
          // Each tab raises its own from the edge it reads, so it shows once in each.
          raiseSuccessToast(trans.__('Vault unlocked'));
        }
        // A missing vault is not a locked one: a new vault opens with no unlock
        // notification, so Create, in the panel or from the set-up notification,
        // raises one, 'Vault created'.
        wasUnlocked = status.initialized ? status.unlocked : null;
        hasVault = status.initialized;
        if (typeof status.now === 'number') {
          ahead = status.now * 1000 - Date.now();
        }
      }
      const left = dismissStale(status, since);
      window.clearTimeout(endTimer);
      const now = ahead === null ? undefined : (Date.now() + ahead) / 1000;
      // A wait already over is left to the poll: its read failed.
      const next = Math.min(
        ...Notification.manager.notifications
          .map(n => waitLeft(n, now))
          .filter(ms => ms > 0)
      );
      if (next < REFRESH_MS) {
        // At least 1 s: a server clock a fraction behind starts no loop of reads.
        endTimer = window.setTimeout(read, Math.max(next, 1000));
      }
      if ((left || hasVault) && timer === null) {
        timer = window.setInterval(read, REFRESH_MS);
        document.addEventListener('visibilitychange', read);
      } else if (!left && !hasVault && timer !== null) {
        window.clearInterval(timer);
        timer = null;
        document.removeEventListener('visibilitychange', read);
      }
    };
    const read = (): void => void panel.poll().then(() => watch());
    const panel = new VaultPanel({
      api,
      openSettings: () =>
        void app.commands.execute('settingeditor:open', {
          // The title in schema/vault.json, which the Settings Editor searches.
          query: 'Vault Extension'
        }),
      execute: command => app.commands.execute(command),
      onRead: watch
    });
    // An added one starts the poll; the last one gone, by a press or a dismissal, stops it.
    Notification.manager.changed.connect(() => watch());
    // One that came before this plugin started.
    watch();
    // Read the state now: the sidebar icon shows whether a vault exists, and a vault
    // notification that came before this plugin started goes if nothing waits for it.
    void panel.refresh();
    // A press on a vault notification reads the state before it asks anything, so one
    // left from an unlock done another way asks nothing. Safari may refuse a passkey
    // request that follows this read. A failed read asks nothing: it is the failure.
    const readOnPress = async (): Promise<IStatus> => {
      try {
        return await api.status();
      } catch (e) {
        const line = `Vault state unreadable (${describeFailure(e)}) - rerun the command`;
        panel.fail(sentence(line), false);
        throw new VaultError(0, line);
      }
    };
    const dock = (side: Side): void => {
      // Lumino re-parents on add(), so the same call docks and moves.
      app.shell.add(panel, side, { rank: PANEL_RANK });
    };

    app.commands.addCommand(UNLOCK_COMMAND, {
      label: trans.__('Unlock Vault With Passkey'),
      describedBy: {
        args: {
          type: 'object',
          properties: {
            nonce: {
              type: 'string',
              description:
                'The relay a failure is posted to; success shows in vault status'
            },
            method: {
              type: 'string',
              enum: ['passkey', 'choose'],
              description:
                "'passkey' (default), or 'choose' for every unlock method"
            },
            caller: {
              type: 'string',
              description:
                'The project that raised the notification; the log names it'
            }
          }
        }
      },
      execute: args =>
        answerCli(
          app,
          args.nonce as string | undefined,
          () =>
            shareUnlock(async () => {
              const host = location.hostname;
              // As the panel's failure notification: one at a time, and the next
              // action or a CLI step done in this tab dismisses it.
              const fail = (text: string): void => panel.fail(text, false);
              const status = await readOnPress();
              if (status.unlocked) {
                return status;
              }
              // The chooser asked for, or no passkey this tab can use: every way in.
              if (
                (args.method as string | undefined) === 'choose' ||
                isIpAddress(host) ||
                matchingSlots(status.slots, host).length === 0
              ) {
                return unlockWithChoice(
                  api,
                  status,
                  host,
                  fail,
                  null,
                  args.caller as string | undefined
                );
              }
              let passkey: { credId: string; prf: string };
              try {
                passkey = await passkeyPrf(status, host);
              } catch (e) {
                // A VaultError comes after the passkey answered with no PRF, and the
                // chooser would only ask for it again.
                if (e instanceof VaultError) {
                  throw e;
                }
                // The slot matches, but its passkey is on another machine or was
                // deleted: offer every way in instead of failing the unlock.
                return unlockWithChoice(
                  api,
                  status,
                  host,
                  fail,
                  null,
                  args.caller as string | undefined
                );
              }
              // Outside the try for the same reason: the passkey has answered, so a
              // refusal reaches the CLI as its one line.
              return api.unlockPasskey(
                passkey.credId,
                passkey.prf,
                null,
                args.caller as string | undefined
              );
            }),
          panel,
          true
        )
    });

    app.commands.addCommand(REGISTER_COMMAND, {
      label: trans.__('Add Vault Passkey'),
      describedBy: {
        args: {
          type: 'object',
          properties: {
            nonce: {
              type: 'string',
              description: 'The relay the outcome is posted to'
            },
            label: {
              type: 'string',
              description: 'The name offered for the new passkey.'
            }
          }
        }
      },
      execute: args =>
        answerCli(
          app,
          args.nonce as string | undefined,
          async () => {
            // The proof is asked here, not at the terminal: no secret has to reach
            // this page through a relay. Read now, not from the state this tab last
            // read: a vault re-created or switched since would be offered the old
            // vault's passkeys, and the browser would create a passkey it refuses.
            const status = await api.status();
            const host = location.hostname;
            if (isIpAddress(host)) {
              // Said before a passphrase is asked for nothing.
              throw new VaultError(0, ipAddressAdvice(status.slots));
            }
            const proof = await askProof(
              api,
              status,
              host,
              'Add passkey',
              true
            );
            const label = (args.label as string) ?? '';
            const stored =
              proof !== null &&
              (await registerWithProof(api, proof, label, host));
            if (!stored) {
              throw new VaultError(0, 'adding the passkey was cancelled');
            }
            return stored;
          },
          panel
        )
    });

    app.commands.addCommand(SETUP_COMMAND, {
      label: trans.__('Set Up Vault'),
      describedBy: {
        args: {
          type: 'object',
          properties: {
            nonce: {
              type: 'string',
              description:
                'The relay a failure is posted to; success shows in vault status'
            }
          }
        }
      },
      execute: args =>
        answerCli(
          app,
          args.nonce as string | undefined,
          async () => {
            const status = await readOnPress();
            await setupVault(api, status, location.hostname);
            // A vault that existed at the press needed no set-up.
            if (!status.initialized) {
              raiseSuccessToast(trans.__('Vault created'));
            }
          },
          panel,
          true
        )
    });

    if (settingRegistry) {
      try {
        connectSettings(
          await settingRegistry.load(VAULT_PLUGIN_ID),
          dock,
          api,
          () => void panel.refresh()
        );
        return;
      } catch (e) {
        console.warn('vault: settings unavailable, using defaults', e);
      }
    }
    dock('right');
  }
};
