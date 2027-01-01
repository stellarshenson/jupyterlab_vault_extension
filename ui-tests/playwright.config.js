/**
 * Configuration for Playwright using default from @jupyterlab/galata
 */
const baseConfig = require('@jupyterlab/galata/lib/playwright-config');
const { WORKERS, serverEnv } = require('./start-servers.js');

// Galata pins the test server to 8888 (with port_retries=0, so it dies rather than
// move) and defaults its own baseURL to match. JUPYTER_TEST_PORT moves both together, so
// the suite can run beside a lab already holding 8888. CI leaves it at the default.
// Worker n has server n, on that port plus n. Set at module scope because the spec files
// and every CLI they spawn read it; the main process only collects tests, as worker 0.
Object.assign(
  process.env,
  serverEnv(Number(process.env.TEST_PARALLEL_INDEX || 0))
);

module.exports = {
  ...baseConfig,
  use: {
    ...baseConfig.use,
    baseURL: `http://localhost:${process.env.JUPYTER_TEST_PORT}`
  },
  // Two tests must never drive ONE server at the same time: they share its process-global
  // state, the notification queue and the relay directory, and whichever page polls first
  // drains the queue for everyone, so a toast meant for one test is rendered - and
  // clicked - in another. Each worker has its own server, so its tests run one by one there.
  workers: WORKERS,
  fullyParallel: true,
  // The same limit again, because --workers overrides only the one above: no worker may
  // get a number that has no server.
  projects: [{ workers: WORKERS }],
  // Never adopts a server it did not start, not even locally. This suite does not merely
  // read a page - it drives a WebAuthn ceremony and posts notifications through a CLI.
  // Adopting a developer's own lab on the default 8888 fires a real toast into their tab,
  // which is the exact harm the runtime-dir and DISCOVERY_ENV isolation exists to prevent,
  // reached by a route neither of them guards. A taken port fails loudly instead: set
  // JUPYTER_TEST_PORT and the suite moves.
  webServer: {
    command: 'node start-servers.js',
    wait: { stdout: /all test servers are ready/ },
    timeout: 120 * 1000,
    // The default SIGKILL leaves no time for the sweep after the servers stop.
    gracefulShutdown: { signal: 'SIGTERM', timeout: 10 * 1000 }
  }
};
