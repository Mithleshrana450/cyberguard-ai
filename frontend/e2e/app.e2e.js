import { expect, test } from '@playwright/test';

const heading = (page, name) => page.getByRole('heading', { name, exact: true, level: 1 });
const menu = (page, name) => page.getByRole('navigation').getByRole('button', { name, exact: true });

async function signIn(page, path = '/') {
    await page.goto(path);
    await page.getByLabel('Work Email').fill('e2e@e2e.example.com');
    await page.locator('#auth-password').fill('Local-E2E-1234');
    await page.locator('form button[type=submit]').click();
    await expect(menu(page, 'Overview')).toBeVisible();
}

test('a wrong password does not sign in', async ({ page }) => {
    await page.goto('/');
    await page.getByLabel('Work Email').fill('e2e@e2e.example.com');
    await page.locator('#auth-password').fill('Wrong-Password-1');
    const answer = page.waitForResponse((r) => r.url().includes('/auth/login'));
    await page.locator('form button[type=submit]').click();
    expect((await answer).status()).toBe(401);
    await expect(page.getByLabel('Work Email')).toBeVisible();
    await expect(menu(page, 'Overview')).toHaveCount(0);
});

test('pages have addresses that work with Back, Forward and reload', async ({ page }) => {
    await signIn(page);
    await expect(page).toHaveURL('/overview');
    await menu(page, 'Assets').click();
    await expect(page).toHaveURL('/asset-inventory');
    await menu(page, 'Incidents').click();
    await expect(page).toHaveURL('/incidents');
    await expect(page).toHaveTitle('Incidents · CyberGuard AI');
    await page.goBack();
    await expect(page).toHaveURL('/asset-inventory');
    await expect(menu(page, 'Assets')).toHaveAttribute('aria-current', 'page');
    await page.goForward();
    await expect(heading(page, 'Incidents')).toBeVisible();
    await page.reload();
    await expect(heading(page, 'Incidents')).toBeVisible();
    await expect(page).toHaveURL('/incidents');
});

test('every menu page opens from its address', async ({ page }) => {
    await signIn(page);
    const names = await page.getByRole('navigation').getByRole('button').allInnerTexts();
    expect(names.length).toBeGreaterThan(14);
    const seen = new Set();
    for (const name of names) {
        await menu(page, name).click();
        await expect(menu(page, name)).toHaveAttribute('aria-current', 'page');
        const path = new URL(page.url()).pathname;
        seen.add(path);
        await page.reload();
        await expect(menu(page, name)).toHaveAttribute('aria-current', 'page');
        expect(new URL(page.url()).pathname).toBe(path);
        await expect(page.locator('main h1')).toBeVisible();
    }
    expect(seen.size).toBe(names.length);
});

test('one incident has an address, also for someone who must sign in first', async ({ page, browser }) => {
    await signIn(page, '/incidents');
    await expect(heading(page, 'Incidents')).toBeVisible();
    await page.getByText('E2E incident').first().click();
    await expect(page).toHaveURL(/\/incidents\/[0-9a-f-]{36}$/);
    const address = page.url();
    await expect(page.getByText('Made for the browser tests').first()).toBeVisible();
    await page.goBack();
    await expect(page).toHaveURL('/incidents');
    await expect(page.getByText('Made for the browser tests')).toHaveCount(0);
    await page.goForward();
    await expect(page.getByText('Made for the browser tests').first()).toBeVisible();
    await menu(page, 'Incidents').click();
    await expect(page).toHaveURL('/incidents');
    await expect(page.getByText('Made for the browser tests')).toHaveCount(0);

    // The form of the links in notification emails.
    await page.goto(`/?open=incidents:${address.split('/').pop()}`);
    await expect(page.getByText('Made for the browser tests').first()).toBeVisible();
    await expect(page).toHaveURL(address);

    const other = await (await browser.newContext()).newPage();
    await signIn(other, address);
    await expect(other.getByText('Made for the browser tests').first()).toBeVisible();
    await expect(other).toHaveURL(address);
    await other.context().close();
});

test('an address gives no access, and an unknown one leads to the overview', async ({ page }) => {
    await signIn(page, '/admin');
    await expect(page.getByText('Not available for your role')).toBeVisible();
    await expect(heading(page, 'Platform Administration')).toHaveCount(0);
    await page.goto('/no-such-page');
    await expect(page).toHaveURL('/overview');
    await page.goto('/incidents/00000000-0000-4000-8000-000000000000');
    await expect(heading(page, 'Incidents')).toBeVisible();
    await expect(page.getByText('Made for the browser tests')).toHaveCount(0);
});

test('signing out leaves no page address behind', async ({ page }) => {
    await signIn(page, '/incidents');
    await page.getByRole('button', { name: /E2E$/ }).last().click();
    await page.getByRole('button', { name: 'Sign out' }).click();
    await expect(page.getByLabel('Work Email')).toBeVisible();
    await expect(page).toHaveURL('/login');
    await page.reload();
    await expect(page.getByLabel('Work Email')).toBeVisible();
});

test('the privacy page opens without signing in', async ({ page }) => {
    await page.goto('/privacy');
    await expect(heading(page, 'Privacy Policy')).toBeVisible();
});

test('a scan can be cancelled, and one left alone finishes', async ({ page }) => {
    await signIn(page, '/scanner');
    const run = page.getByRole('button', { name: 'Run Scan' });
    const cancel = page.getByRole('button', { name: 'Cancel scan' });
    await page.getByLabel(/I confirm I am authorized/).check();
    await expect(cancel).toHaveCount(0);
    await run.click();
    await cancel.click();
    await expect(page.getByText('Scan cancelled')).toBeVisible();
    await expect(cancel).toHaveCount(0);
    await run.click();
    await expect(cancel).toBeVisible();
    await expect(page.getByText(/Vulnerabilities: \d+ new/)).toBeVisible({ timeout: 25_000 });
    await expect(cancel).toHaveCount(0);
});
