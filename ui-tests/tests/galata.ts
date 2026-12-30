import { expect, test as galataTest } from '@jupyterlab/galata';

/**
 * Galata ends each of the two waits after a page load at 15 s. A correct lab on a
 * loaded machine starts slower, so both waits get this limit.
 */
const START_LIMIT = 60000;

/** Wait for a part of the start, on time added to the test's own. */
function waitForStart(
  page: any,
  condition: () => Promise<boolean>
): Promise<void> {
  const info = galataTest.info();
  info.setTimeout(info.timeout + START_LIMIT);
  return page.waitForCondition(condition, START_LIMIT);
}

const test = galataTest.extend({
  page: async ({ page }, use) => {
    // The first wait, for the plugins: Galata has no fixture for it.
    (page as any).waitForAppStarted = () =>
      waitForStart(page, () =>
        page.evaluate(async () => {
          const app = (window as any).jupyterapp;
          await app?.started;
          return !!app;
        })
      );
    await use(page);
  },
  // The second wait, for the active Launcher tab: Galata's steps.
  waitForApplication: async ({ baseURL }, use) => {
    await use(async (page, helpers) => {
      await page.locator('#jupyterlab-splash').waitFor({ state: 'detached' });
      await waitForStart(helpers, () =>
        helpers.activity.isTabActive('Launcher')
      );
      if (!(await helpers.isInSimpleMode())) {
        await helpers.activity.activateTab('Launcher');
      }
    });
  }
});

export { expect, test };
