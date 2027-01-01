# Integration Testing

This folder contains the integration tests of the extension.

They are defined using [Playwright](https://playwright.dev/docs/intro) test runner
and [Galata](https://github.com/jupyterlab/jupyterlab/tree/main/galata) helper.

The Playwright configuration is defined in [playwright.config.js](./playwright.config.js).

The JupyterLab server configuration to use for the integration test is defined
in [jupyter_server_test_config.py](./jupyter_server_test_config.py).

The default configuration will produce video for failing tests and an HTML report.

> There is a UI mode that you may like; see [that video](https://www.youtube.com/watch?v=jF0yA-JLQW0).

## Run the tests

> All commands are assumed to be executed from the root directory

To run the tests, you need to:

1. Compile the extension:

```sh
jlpm install
jlpm build:prod
```

> Check the extension is installed in JupyterLab.

2. Install test dependencies (needed only once):

```sh
cd ./ui-tests
jlpm install
jlpm playwright install
cd ..
```

3. Execute the [Playwright](https://playwright.dev/docs/intro) tests:

```sh
cd ./ui-tests
jlpm playwright test
```

Each Playwright worker has its own Jupyter server, because the notification queue and the
relay folder belong to the server. [start-servers.js](./start-servers.js) starts all servers
before the first test. Two variables change the run:

- `JUPYTER_TEST_WORKERS` - the number of workers and servers; the default is a quarter of
  the CPUs, at least 1 and at most 12. `--workers` can lower the number of workers, but it
  does not change the number of servers and cannot raise the workers above it
- `JUPYTER_TEST_PORT` - the port of the first server, 8888 by default; the other servers
  use the ports after it. Choose a range below 32768, because Linux gives the ports from
  32768 to 60999 to outgoing connections

The servers serve only three lab extensions: this one, its dependency
`jupyterlab_notifications_extension` and the helper extension of Galata. `start-servers.js`
copies the first two from the installed ones before the servers start, so an installation
during a run does not change them. The run does not start when one of these two is not
installed.

The servers do not use the Jupyter configuration of your computer, because
`start-servers.js` sets `JUPYTER_NO_CONFIG` for them.
[jupyter_server_test_config.py](./jupyter_server_test_config.py) names the server extensions
that they load and ignores the `overrides.json` and `overrides.d` of your JupyterLab
installation. A server that you start with `jlpm start` still reads your Jupyter
configuration.

Galata sets `port_retries = 0`, so a server dies rather than move if its port is taken. The
suite never adopts a server it did not start, so a taken port stops the run before the first
test. If you already have JupyterLab on 8888, you must move the suite:

```sh
cd ./ui-tests
JUPYTER_TEST_PORT=21000 jlpm playwright test
```

To run one test, one server is enough:

```sh
cd ./ui-tests
JUPYTER_TEST_PORT=21000 JUPYTER_TEST_WORKERS=1 jlpm playwright test -g "<title>"
```

These tests spawn the real `jupyterlab-vault` binary, which finds its server on its
own - so the suite has to make sure it can only ever find this one. That takes three
guards together, and none of them is sufficient alone:

- `JUPYTER_RUNTIME_DIR` is redirected to a private folder for each worker, so
  `jupyter server list` shows only the worker's own server and not a lab you have open
- the variables that name a lab to the CLI (`JUPYTER_SERVER_URL`,
  `JUPYTERHUB_SERVICE_PREFIX`) and its fallback tokens are subtracted from its environment,
  and `JUPYTER_PORT` is pinned to the worker's own port. Redirecting the runtime dir alone is
  not isolation - an empty server list is exactly what makes the CLI guess, and it then
  posts to `JUPYTER_PORT` (8888 when only `JUPYTERHUB_SERVICE_PREFIX` is set) with your
  `JUPYTERHUB_API_TOKEN`
- the server is never reused, only started, so the suite cannot drive a lab of yours that
  happens to answer on the port

Scratch state is in `.tmp-workers/<first port>/`, one folder for each server and one for the
copied lab extensions. It is swept before the servers start and again after they stop, and it
is gitignored. Two runs on different ports can run at the same time in one checkout.

Test results will be shown in the terminal. In case of any test failures, the test report
will be opened in your browser at the end of the tests execution; see
[Playwright documentation](https://playwright.dev/docs/test-reporters#html-reporter)
for configuring that behavior.

## Update the tests snapshots

> All commands are assumed to be executed from the root directory

If you are comparing snapshots to validate your tests, you may need to update
the reference snapshots stored in the repository. To do that, you need to:

1. Compile the extension:

```sh
jlpm install
jlpm build:prod
```

> Check the extension is installed in JupyterLab.

2. Install test dependencies (needed only once):

```sh
cd ./ui-tests
jlpm install
jlpm playwright install
cd ..
```

3. Execute the [Playwright](https://playwright.dev/docs/intro) command:

```sh
cd ./ui-tests
jlpm playwright test -u
```

> Some discrepancy may occurs between the snapshots generated on your computer and
> the one generated on the CI. To ease updating the snapshots on a PR, you can
> type `please update playwright snapshots` to trigger the update by a bot on the CI.
> Once the bot has computed new snapshots, it will commit them to the PR branch.

## Create tests

> All commands are assumed to be executed from the root directory

To create tests, the easiest way is to use the code generator tool of playwright:

1. Compile the extension:

```sh
jlpm install
jlpm build:prod
```

> Check the extension is installed in JupyterLab.

2. Install test dependencies (needed only once):

```sh
cd ./ui-tests
jlpm install
jlpm playwright install
cd ..
```

3. Start the server:

```sh
cd ./ui-tests
jlpm start
```

4. Execute the [Playwright code generator](https://playwright.dev/docs/codegen) in **another terminal**:

```sh
cd ./ui-tests
jlpm playwright codegen localhost:8888
```

## Debug tests

> All commands are assumed to be executed from the root directory

To debug tests, a good way is to use the inspector tool of playwright:

1. Compile the extension:

```sh
jlpm install
jlpm build:prod
```

> Check the extension is installed in JupyterLab.

2. Install test dependencies (needed only once):

```sh
cd ./ui-tests
jlpm install
jlpm playwright install
cd ..
```

3. Execute the Playwright tests in [debug mode](https://playwright.dev/docs/debug):

```sh
cd ./ui-tests
jlpm playwright test --debug
```

## Upgrade Playwright and the browsers

To update the web browser versions, you must update the package `@playwright/test`:

```sh
cd ./ui-tests
jlpm up "@playwright/test"
jlpm playwright install
```
