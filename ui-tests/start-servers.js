/**
 * One Jupyter server per Playwright worker, each with its own port and scratch folder.
 *
 * playwright.config.js runs this file as `webServer.command` and reads WORKERS and
 * serverEnv from it. The scratch folders accumulate real ceremony output - PRF values and
 * a plaintext passphrase - and server records with a cookie secret. All of it is
 * gitignored, and none of it is anyone's real key since the ceremonies run against a CDP
 * virtual authenticator. It still gets swept, before the servers start and after they
 * stop: the suite deliberately moves this material off /dev/shm (tmpfs, gone at reboot)
 * and onto disk inside a checkout.
 *
 * The first port of the run names the folder, so a second run in the same checkout does
 * not delete the folder of a live one. The folder of a killed start-servers.js process
 * stays until the next run on the same port or until someone deletes it.
 *
 * Both sweeps are here and NOT in a globalSetup or globalTeardown. Playwright runs these
 * two while the servers run, so a globalSetup sweep deletes the runtime records the live
 * servers have just written: `jupyter server list` is then empty for the whole run and the
 * CLI under test silently falls back to its env guess instead of discovering anything.
 */
const { execFileSync, spawn } = require('child_process');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const { setTimeout: sleep } = require('timers/promises');

const BASE_PORT = Number(process.env.JUPYTER_TEST_PORT || '8888');

const SCRATCH = path.join(__dirname, '.tmp-workers', String(BASE_PORT));
const LABEXTENSIONS = path.join(SCRATCH, 'labextensions');

// The extension under test and its dependency in pyproject.toml, which raises the toasts.
const NEEDED_LABEXTENSIONS = [
  '@stellarshenson/jupyterlab-vault-extension',
  '@stellarshenson/jupyterlab-notifications-extension'
];

const WORKERS =
  Number(process.env.JUPYTER_TEST_WORKERS) ||
  Math.max(1, Math.min(12, Math.floor(os.availableParallelism() / 4)));

/** The environment that server `index`, and the worker that drives it, run with. */
const serverEnv = index => ({
  JUPYTER_TEST_PORT: String(BASE_PORT + index),
  JUPYTER_TEST_SCRATCH: path.join(SCRATCH, String(index)),
  JUPYTER_TEST_LABEXTENSIONS: LABEXTENSIONS,
  // `jupyter server list` is how the CLI finds the server to post its trigger to, and it
  // scans the Jupyter runtime directory. Point it at a private one so the worker's own
  // server is the only one listed: with the shared default a developer's own lab is
  // listed too, and the CLI would raise its toast in that real tab while the test waits.
  //
  // This is only half the isolation, and on its own it is worse than none: emptying the
  // list is exactly what arms cli.py's env-based fallback onto a real lab. cli.spec.ts's
  // DISCOVERY_ENV subtraction is the other half - neither is sufficient alone.
  // Deliberately not `||`-overridable: an inherited JUPYTER_RUNTIME_DIR pointing at a
  // developer's real runtime is the precise thing this exists to prevent.
  JUPYTER_RUNTIME_DIR: path.join(SCRATCH, String(index), '.tmp-runtime')
});

const sweep = () => fs.rmSync(SCRATCH, { recursive: true, force: true });

/** A copy, so that an installation during a run cannot change the served extensions. */
const copyLabextensions = () => {
  // stderr inherited: by default Node writes it itself, which fails when Playwright was
  // killed and ends this process without `stop`.
  const { data } = JSON.parse(
    execFileSync('jupyter', ['--paths', '--json'], {
      stdio: ['ignore', 'pipe', 'inherit']
    })
  );
  for (const name of NEEDED_LABEXTENSIONS) {
    const installed = data
      .map(dir => path.join(dir, 'labextensions', name))
      .find(dir => fs.existsSync(path.join(dir, 'package.json')));
    if (!installed) {
      throw new Error(`The suite needs the lab extension ${name}: install it`);
    }
    // A development install is a link to the checkout.
    fs.cpSync(installed, path.join(LABEXTENSIONS, name), {
      recursive: true,
      dereference: true
    });
  }
};

const main = async () => {
  const envs = Array.from({ length: WORKERS }, (_, index) => serverEnv(index));
  // Before the sweep: a taken port can be a live run that still uses the scratch folder.
  for (const { JUPYTER_TEST_PORT } of envs) {
    await new Promise((resolve, reject) => {
      const probe = net.createServer().once('error', reject);
      probe.listen(Number(JUPYTER_TEST_PORT), () => probe.close(resolve));
    });
  }
  const servers = new Set();
  const stop = () =>
    servers.forEach(server => server.killed || server.kill('SIGTERM'));
  // Playwright sends SIGTERM at the end of a run; standard input ends when Playwright
  // itself was killed. Set before the copy, so that a signal during it still ends in the
  // sweep.
  process.on('SIGTERM', stop);
  process.stdin.on('end', stop).resume();

  sweep();
  try {
    copyLabextensions();
  } catch (error) {
    sweep();
    throw error;
  }

  for (const env of envs) {
    const tmp = path.join(env.JUPYTER_TEST_SCRATCH, 'tmp');
    fs.mkdirSync(tmp, { recursive: true });
    // Not `jlpm start`: the signal must reach the server itself.
    const server = spawn(
      'jupyter',
      ['lab', '--config', 'jupyter_server_test_config.py'],
      {
        env: {
          ...process.env,
          ...env,
          // The servers do not use the Jupyter configuration of this computer: a configured
          // Content-Security-Policy hid a page that a default server blocks.
          // JUPYTER_CONFIG_DIR is not enough: jupyter_core also reads etc/jupyter of the
          // environment.
          JUPYTER_NO_CONFIG: '1',
          // JUPYTER_NO_CONFIG makes a temporary folder that jupyter_core never deletes.
          // Here the sweep deletes it.
          TMPDIR: tmp
        },
        stdio: ['ignore', 'ignore', 'inherit']
      }
    );
    servers.add(server);
    // The first server to exit, whatever the reason, ends the others. That ends the run
    // only during the start: later, Playwright runs the remaining tests and they fail.
    server.on('exit', () => {
      servers.delete(server);
      stop();
      if (!servers.size) {
        sweep();
        process.exit(1);
      }
    });
  }

  for (const { JUPYTER_TEST_PORT } of envs) {
    while (
      !(await fetch(`http://localhost:${JUPYTER_TEST_PORT}/lab`).catch(
        () => undefined
      ))
    ) {
      await sleep(250);
    }
  }
  console.log('all test servers are ready');
};

module.exports = { WORKERS, serverEnv };

if (require.main === module) {
  main();
}
