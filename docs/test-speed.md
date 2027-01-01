# Test run speed

Where one full test run spent its time, the route chosen to shorten it, and the result. The chosen route, parallel execution with design changes, is implemented: the phases add up to 197.7 s, against 1908.0 s before.

- **Criteria** - this document is the record for `ACC-SPEED-572-PROFILE`, `ACC-SPEED-573-ROUTE` and `ACC-SPEED-574-INEFFICIENT` in [acc-crit-vault.md](acc-crit-vault.md)
- **State** - implemented on 2027-01-01 on top of commit `6e8082d`, version 1.2.36; "before" is that commit
- **Machine** - 64 logical CPUs, 32 physical cores; other sessions also used the machine: the load average was 17 to 52 at the measurement before the change and up to 186 during the later runs
- **Numbers** - a number is measured unless the text marks it as expected

## Result

| Phase             | Command                                              | Before   | Share | After   | Result of the run after           |
| ----------------- | ---------------------------------------------------- | -------- | ----- | ------- | --------------------------------- |
| Install and build | `BUMP=none make install`                             | 35.0 s   | 2 %   | 35.0 s  | not changed, not measured again   |
| Jest              | `jlpm test`                                          | 20.0 s   | 1 %   | 20.0 s  | not changed, not measured again   |
| pytest            | `python3 -m pytest jupyterlab_vault_extension/tests` | 685.7 s  | 36 %  | 68.7 s  | 1738 passed, 0 failed, 16 workers |
| Galata            | `jlpm playwright test` in `ui-tests/`                | 1167.3 s | 61 %  | 74 s    | 158 passed, 0 failed, 12 workers  |
| Sum               |                                                      | 1908.0 s |       | 197.7 s | sum of the phases, not one run    |

- **pytest after** - the median of 9 complete runs; 8 took 62.8 s to 83.1 s and one took 163.5 s, where the three cookie tests ended last; the cause of that longer run is not proven; these runs had 1738 tests
- **pytest with the test added later** - 1739 passed, 0 failed, in 24.87 s by the time that pytest prints; this is one run after a restart of the container, and it is not in the median
- **Galata after** - the median of 3 runs in a row: 73 s, 74 s and 76 s, measured in whole seconds; the load average at the end of each run was 31 to 34
- **Galata before the servers ignored the Jupyter configuration of the computer** - 109.8 s, 117.7 s and 127.6 s, with a load average of 76 to 125 at the end of each run; the loads differ, so the effect of the configuration on the time is not known
- **Not in the sum** - `make test` also runs `.github/scripts/check_auth.py`, 3.1 s

## Inefficient sites

### pytest

The 22 test calls that took 2 s or more before, and the three shorter tests with a fixed wait. "After" is one run of these tests in one process on the implemented code. Files are in `jupyterlab_vault_extension/tests/`.

| Site                                                                                  | File                     | Before  | After            | Change                     |
| ------------------------------------------------------------------------------------- | ------------------------ | ------- | ---------------- | -------------------------- |
| `test_wget_loads_the_cookies_txt_of_vault_get_through_a_process_substitution`         | `test_cookie_e2e.py`     | 33.03 s | 18.96 s          | one file search            |
| `test_a_tool_under_exec_env_sends_the_cookies_and_leaves_no_file`                     | `test_cookie_e2e.py`     | 31.31 s | 17.96 to 34.84 s | one file search, see below |
| `test_curl_reads_the_lines_of_get_format_headers_from_standard_input`                 | `test_cookie_e2e.py`     | 28.92 s | 18.64 s          | one file search            |
| `test_nobody_pressing_gives_one_wait_then_failures_at_once`                           | `test_vault_unlock.py`   | 8.27 s  | 5.68 s           | first wait 3 s, before 6 s |
| `test_a_wait_on_a_stopped_raiser_ends_at_its_window_and_puts_that_on_record`          | `test_vault_unlock.py`   | 6.78 s  | 6.41 s           | stays                      |
| `test_nobody_pressing_the_set_up_gives_one_wait_then_failures_at_once`                | `test_vault_unlock.py`   | 6.27 s  | 3.60 s           | first wait 3 s, before 6 s |
| `test_a_set_up_wait_under_way_shares_the_notification_of_a_raiser_that_stops[a kill]` | `test_vault_unlock.py`   | 4.63 s  | 1.56 s           | poll each 0.2 s            |
| `test_a_set_up_wait_under_way_shares_the_notification_of_a_raiser_that_stops[Ctrl-C]` | `test_vault_unlock.py`   | 4.62 s  | 1.60 s           | poll each 0.2 s            |
| `test_a_stopped_first_process_leaves_its_notification_to_the_waiters[Ctrl-C]`         | `test_vault_unlock.py`   | 3.67 s  | 1.46 s           | poll each 0.2 s            |
| `test_a_stopped_first_process_leaves_its_notification_to_the_waiters[a kill]`         | `test_vault_unlock.py`   | 3.66 s  | 1.50 s           | poll each 0.2 s            |
| `test_a_cancelled_unlock_ends_all_eight_waits_at_once`                                | `test_vault_unlock.py`   | 3.48 s  | 2.73 s           | poll each 0.2 s            |
| `test_cli_server_stopped_and_route_404_exit_one_line_and_write_nothing`               | `test_auth_cli.py`       | 3.41 s  | 0.07 s           | no real server search      |
| `test_an_expired_possession_keyring_is_made_again`                                    | `test_vault_holders.py`  | 2.72 s  | 0.94 s           | ends when the key is gone  |
| `test_the_unlock_password_opens_the_vault_only_with_a_code`                           | `test_vault_routes.py`   | 2.67 s  | 0.10 s           | low Argon2id cost          |
| `test_the_key_is_gone_after_its_ttl[gpg-agent]`                                       | `test_vault_holders.py`  | 2.52 s  | 2.01 s           | ends when the key is gone  |
| `test_the_key_is_gone_after_its_ttl[keyctl]`                                          | `test_vault_holders.py`  | 2.51 s  | 0.15 s           | ends when the key is gone  |
| `test_the_key_is_gone_after_its_ttl[memory]`                                          | `test_vault_holders.py`  | 2.50 s  | 1.01 s           | ends when the key is gone  |
| `test_six_forged_checks_count_nothing_and_the_app_pair_still_opens`                   | `test_vault_webauthn.py` | 2.29 s  | 0.13 s           | low Argon2id cost          |
| `test_an_unlock_from_elsewhere_ends_all_eight_waits`                                  | `test_vault_unlock.py`   | 2.25 s  | 1.41 s           | poll each 0.2 s            |
| `test_eight_processes_raise_one_notification_and_one_press_lets_all_go_on`            | `test_vault_unlock.py`   | 2.18 s  | 1.40 s           | poll each 0.2 s            |
| `test_a_cancelled_set_up_ends_all_eight_waits_at_once`                                | `test_vault_unlock.py`   | 2.13 s  | 1.62 s           | poll each 0.2 s            |
| `test_the_rest_unlock_answers_each_refusal_with_its_status`                           | `test_vault_webauthn.py` | 2.05 s  | 0.13 s           | low Argon2id cost          |
| `test_the_vault_locks_itself_at_expiry`                                               | `test_vault_routes.py`   | 1.82 s  | 1.52 s           | the wait of 1.5 s stays    |
| `test_memory_wipes_the_page_at_expiry_without_being_asked`                            | `test_vault_holders.py`  | 1.60 s  | 1.60 s           | the wait of 1.6 s stays    |
| `test_add_refuses_a_duplicate_and_edit_changes_only_given_fields`                     | `test_vault_routes.py`   | 1.46 s  | 1.17 s           | the wait of 1.1 s stays    |

`test_a_tool_under_exec_env_sends_the_cookies_and_leaves_no_file` took 34.84 s as the first cookie test of the run, and 20.30 s, 18.44 s and 17.96 s in three later runs alone. In three pairs of the version before and the implemented version, each alone and started at the same moment, it took 45.14 s and 31.75 s, 31.16 s and 18.05 s, 30.72 s and 18.38 s. The file search took place on a folder with many files: `/tmp` held 1,527,809 files before the change, and `/tmp` and `/dev/shm` held 2,125,020 after it. That the first search is slower because the file data is not yet in memory is expected, not proven.

Reasons of the sites that stay:

- **Stopped raiser, 6 s** - the second process must start and read the record inside the 6 s window of the stopped first process; after the window it raises its own notification and the test fails
- **Vault locks itself, 1.5 s** - the test key lives 1 s, and the wait must pass its end
- **Memory wipe, 1.6 s** - the test key lives 1 s, and the test proves that the timer wipes the page without a request
- **Edit of an entry, 1.1 s** - time stamps hold whole seconds, so the edit must come in a later second than the add
- **Pause of 1 s in the tests with eight processes** - it is the time in which a process could raise a second notification

### Galata

The 12 slowest tests before. "Baseline" is the complete run before the change. "Old" and "new" are the two versions of the test, each alone and started at the same moment, so they had the same load. The times of `a revealed or externally read entry` are the slowest of three such pairs. Files are in `ui-tests/tests/`.

| Site                                                                                                                | File                                 | Baseline | Old    | New    | Change                     |
| ------------------------------------------------------------------------------------------------------------------- | ------------------------------------ | -------- | ------ | ------ | -------------------------- |
| the Vault unlocked toast leaves no centre row, by its close button or its 3 s autoClose                             | `vault.spec.ts`                      | 35.2 s   | 45.4 s | 27.4 s | clock jump over the poll   |
| vault add --cookies --in-browser asks one paste field: Submit adds the entry, Cancel exits 1                        | `vault.spec.ts`                      | 24.0 s   | 29.3 s | 23.7 s | clock jump over the poll   |
| copy re-offers the click when even the recovery write is refused                                                    | `jupyterlab_vault_extension.spec.ts` | 21.8 s   | 26.6 s | 13.7 s | clock run over the retries |
| an unlock notification leaves the tab once the vault is opened another way, and a press then asks nothing           | `vault.spec.ts`                      | 21.1 s   | 26.4 s | 18.0 s | clock jump over the poll   |
| copy refused past its retry window offers a click that finishes it                                                  | `jupyterlab_vault_extension.spec.ts` | 21.1 s   | 25.1 s | 11.5 s | clock run over the retries |
| a press on an unlock notification before the tab reads the vault opened another way reads it first and asks nothing | `vault.spec.ts`                      | 20.9 s   | 25.6 s | 17.9 s | clock jump over the poll   |
| the unlock toast appears with the panel hidden                                                                      | `vault.spec.ts`                      | 20.8 s   | 31.0 s | 21.5 s | clock jump over the poll   |
| one held key on Remove removes no unlock method, and a second press does                                            | `vault.spec.ts`                      | 19.8 s   | 27.3 s | 18.0 s | clock run over the hold    |
| a revealed or externally read entry shows its use without a manual refresh                                          | `vault.spec.ts`                      | 19.3 s   | 20.0 s | 10.8 s | clock jump over the poll   |
| a poll that redraws the list keeps its scroll and the visible row                                                   | `vault.spec.ts`                      | 19.2 s   | 22.8 s | 12.4 s | clock jump over the poll   |
| the PRF is deterministic across two separate CLI invocations                                                        | `cli.spec.ts`                        | 16.6 s   | 27.1 s | 24.8 s | stays, code not changed    |
| a web secret's row has no icon, and an expired jar the expired badge                                                | `vault.spec.ts`                      | 13.2 s   | 15.1 s | 11.0 s | page date set 60 s ahead   |

The table was measured before the servers got their private lab extension folder. With that folder, `the unlock toast appears with the panel hidden` took 7.0 s, 7.1 s and 6.8 s, and the version of commit `6e8082d`, started at the same moments, took 20.6 s, 21.2 s and 20.6 s.

Reasons of the sites that stay:

- **PRF test** - it proves the same PRF across processes, so it needs its three runs of the real CLI; the difference between 27.1 s and 24.8 s is variation
- **Page load for each test** - each test needs a new page and a new authenticator; one server for each worker shortens the run instead
- **Two tabs, `vault.spec.ts:3126` and `3147`, 2 s each** - they prove that no toast arrives from the other tab through the server, which takes real time
- **Glide, `vault.spec.ts:1106` and `1122`, 0.4 s and 2.5 s** - the trace must record the real main-thread work of the swipe and the glide
- **Second click on Remove, `vault.spec.ts:254`, 0.6 s** - the panel ignores a confirming click in the first half second
- **Rotated data key, `vault.spec.ts:2159`, 1.1 s** - the server writes the date in whole seconds
- **Confirm remove, `auth.spec.ts:2009`, 5 s** - the page holds the confirmation for 4 s; the wait is one part of one test, and with 12 workers its effect on the run is expected to be small
- **Cancel, `auth.spec.ts:2307`, 0.5 s** - it proves that no request follows

### Jest

Jest printed a time for two slow suites: `src/__tests__/vault.spec.ts` 13.617 s and `src/__tests__/swipe.spec.ts` 10.655 s. Both stay: Jest already runs the suites in parallel, and the run took 26.0 s with the default workers and 29.5 s with `--maxWorkers=8`, against 20.0 s before.

## Route comparison

Each expected time is a sum of phase times that were measured before the implementation.

| Route                                      | Expected full run | Install and build | Jest   | pytest  | Galata   |
| ------------------------------------------ | ----------------- | ----------------- | ------ | ------- | -------- |
| No change (measured)                       | 1908.0 s          | 35.0 s            | 20.0 s | 685.7 s | 1167.3 s |
| Design changes                             | 1538.1 s          | 35.0 s            | 20.0 s | 315.8 s | 1167.3 s |
| Parallel execution                         | 304.7 s           | 35.0 s            | 20.0 s | 61.7 s  | 188.0 s  |
| **Parallel execution with design changes** | **299.7 s**       | 35.0 s            | 20.0 s | 56.7 s  | 188.0 s  |

The chosen route is **parallel execution with design changes**.

- **Time** - parallel execution gives almost all of the saving
- **Reliability** - parallel execution alone keeps a race that failed in 52 of 400 repeated runs
- **CPU use** - the design changes reach a similar pytest time with 16 workers instead of 32

The pytest times are from 32 workers for parallel execution and from 16 workers for both together. The Galata time is the slower of two runs with 12 workers; 16 workers took 207.0 s and 8 workers 217.0 s.

## Implementation

pytest:

- **Workers** - `pyproject.toml` adds `pytest-xdist` to the `test` extras and sets `-n logical --maxprocesses=16 --dist worksteal`; `make test` and CI run a plain `pytest`, so they use it
- **Argon2id** - an autouse fixture in `conftest.py` sets the lowest cost, because the suite derives 2224 keys; the 4 tests that check the production cost have the marker `production_kdf`
- **File search** - the cookie tests run one `find -newerct` after the command instead of two lists of all files; this also finds an existing file that the command changed
- **Race** - the helper `renewal_wait` in `test_auth_routes.py` no longer reads a list that another thread fills; 0 of 1400 repeated runs failed
- **Waits** - the waits in the table above end earlier; the limit for the refused calls is still 6 s

Galata:

- **Servers** - `ui-tests/playwright.config.js` and `ui-tests/start-servers.js` give each worker its own Jupyter server, port and folder in `ui-tests/.tmp-workers/<port>/`; `start-servers.js` replaces `sweep-scratch.js`
- **Lab extensions** - `start-servers.js` copies this extension and `jupyterlab_notifications_extension` to `ui-tests/.tmp-workers/<port>/labextensions/` before the servers start; the servers load only these two and the helper extension of Galata, so an installation during a run does not change them
- **Configuration** - `start-servers.js` sets `JUPYTER_NO_CONFIG` for the servers, and `jupyter_server_test_config.py` names the server extensions that they load and ignores `overrides.json` and `overrides.d` of the JupyterLab installation; the Jupyter configuration of the developer had hidden `DEF-AUTHUI-193-PAGE-POLICY` in [defects-vault.md](defects-vault.md)
- **Worker count** - a quarter of the CPUs, at least 1 and at most 12
- **Notification queue** - `ui-tests/tests/galata.ts` empties the queue of the server before each page opens, so no test sees a notification of an earlier test
- **Page clock** - the tests in the table above move the clock of the page instead of waiting for the 15 s poll or the retries
- **Relay folder** - `copy puts a staged secret on the clipboard and consumes the relay` now creates the folder that it writes to, so it also passes as the first test on a new server

The collected tests are the 1738 pytest ids and 158 Galata titles of commit `6e8082d`, and one new pytest test, `test_only_the_page_answer_lets_its_inline_script_and_style_run`. Each changed test failed when the behaviour that it checks was broken in a copy of the tree.

## How to run

`<port>` is a free port below 32768. With more workers, the ports after it must also be free. [ui-tests/README.md](../ui-tests/README.md) describes the two variables.

```bash
# all pytest tests, parallel; then one process, for example for a debugger
python3 -m pytest jupyterlab_vault_extension/tests
python3 -m pytest jupyterlab_vault_extension/tests -n 0

# time of one pytest test
python3 -m pytest jupyterlab_vault_extension/tests/test_cookie_e2e.py -n 0 --durations=0

# all Galata tests, parallel; then one test with one worker and one server
cd ui-tests
JUPYTER_TEST_PORT=<port> jlpm playwright test
JUPYTER_TEST_PORT=<port> JUPYTER_TEST_WORKERS=1 jlpm playwright test -g "<title>"
```

## Caveats

- **CI** - no CI run was made; a runner with 4 CPUs gets 4 pytest workers and 1 Galata worker, so its Galata time is expected to change little; pytest limited to 4 CPUs took 165.8 s with coverage, 93 % in total
- **Required plugin** - pytest stops with an unknown-option error where `pytest-xdist` is missing; `make install` installs the test extras
- **Argon2id cost** - a CLI or helper process that a test starts still pays the production cost
- **File search** - its time depends on the number of files in `/tmp`
- **Shared environment** - the Galata servers still use JupyterLab, the server extensions and the `jupyterlab-vault` command of the Python environment; an installation of one of these during a run is expected to be able to fail a test, which was not tested
- **Configuration of the developer** - a server that `jlpm start` starts still reads the Jupyter configuration of the computer; the `jupyterlab-vault` command that the tests start has a temporary home folder, but still reads `etc/jupyter` of the Python environment
- **Variation** - the times depend on the load of the machine; compare two versions only when they run at the same moment

The raw data is in `tmp/workflows/faster-test-run/`. Git ignores `tmp/`, and `make mrproper` deletes it.
