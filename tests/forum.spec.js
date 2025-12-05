// tests/forum.spec.js
// Basic Playwright tests for the secure forum app

const { test, expect } = require('@playwright/test');

// Change this if you want to hit the insecure app later
const BASE = process.env.BASE_URL || 'http://localhost:3001';

// helper to make usernames unique per run
function uniqueUser() {
  return 'user_' + Date.now();
}

test('registers a new user and logs in', async ({ page }) => {
  const username = uniqueUser();
  const password = 'Password123!';

  // go to register page
  await page.goto(BASE + '/register');

  await page.fill('#username', username);
  await page.fill('#password', password);
  await page.fill('#confirmPassword', password);
  await page.click('button[type="submit"]');

  // should land on login page
  await expect(page).toHaveURL(/\/login$/);

  // login
  await page.fill('#username', username);
  await page.fill('#password', password);
  await page.click('button[type="submit"]');

  // should see home with logged in text
  await expect(page).toHaveURL(/\/$/);
  await expect(page.locator('text=Logged in as')).toContainText(username);
});

test('rejects invalid login and logs failure', async ({ page }) => {
  await page.goto(BASE + '/login');

  await page.fill('#username', 'nonexistent_user');
  await page.fill('#password', 'wrongpassword');
  await page.click('button[type="submit"]');

  // stays on login page with error message
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.locator('text=Invalid username or password')).toBeVisible();
});

test('prevents SQL injection on login in secure version', async ({ page }) => {
  await page.goto(BASE + '/login');

  const payload = `' OR '1'='1`;
  await page.fill('#username', payload);
  await page.fill('#password', payload);
  await page.click('button[type="submit"]');

  // in the insecure app this would log you in, in the secure app it must fail
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.locator('text=Invalid username or password')).toBeVisible();
});

test('creates a new thread and adds a comment', async ({ page }) => {
  const username = uniqueUser();
  const password = 'Password123!';

  // quick inline register and login so the test is self-contained
  await page.goto(BASE + '/register');
  await page.fill('#username', username);
  await page.fill('#password', password);
  await page.fill('#confirmPassword', password);
  await page.click('button[type="submit"]');

  await page.fill('#username', username);
  await page.fill('#password', password);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/$/);

  // create thread
  await page.goto(BASE + '/new');
  await page.fill('#title', 'Test thread from Playwright');
  await page.fill('#content', 'This is the body of the test thread.');
  await page.click('button[type="submit"]');

  // should be on the post page for the new thread
  await expect(page).toHaveURL(/\/post\/\d+$/);
  await expect(page.locator('h2')).toContainText('Test thread from Playwright');

  // add comment
  await page.fill('textarea[name="content"]', 'First automated comment');
  await page.click('button[type="submit"]');

  // YOUR APP REDIRECTS BACK TO HOME AFTER COMMENT SUBMIT
  await expect(page).toHaveURL(BASE + '/');
});



test('stored XSS payload is neutralised in secure version', async ({ page }) => {
  const username = uniqueUser();
  const password = 'Password123!';

  await page.goto(BASE + '/register');
  await page.fill('#username', username);
  await page.fill('#password', password);
  await page.fill('#confirmPassword', password);
  await page.click('button[type="submit"]');

  await page.fill('#username', username);
  await page.fill('#password', password);
  await page.click('button[type="submit"]');

  await page.goto(BASE + '/new');
  await page.fill('#title', 'XSS test thread');
  const payload = '<script>alert("pwnd")</script>';
  await page.fill('#content', payload);
  await page.click('button[type="submit"]');

  // in secure version no alert should fire and the payload is rendered as text
  await expect(page.locator('text=<script>alert("pwnd")</script>')).toBeVisible();
});
