import fs from 'node:fs';
import { defineConfig } from '@playwright/test';

const customChrome = process.env.PLAYWRIGHT_CHROME_PATH;
const systemChrome = !process.env.CI && fs.existsSync('/bin/google-chrome') ? '/bin/google-chrome' : undefined;
const executablePath = customChrome || systemChrome;

export default defineConfig({
  testDir: './e2e',
  timeout: 30_000,
  retries: process.env.CI ? 1 : 0,
  reporter: [['list']],
  fullyParallel: false,
  workers: 1,
  use: {
    viewport: { width: 1280, height: 800 },
    headless: true,
    launchOptions: executablePath
      ? {
          executablePath,
          args: ['--no-sandbox', '--disable-dev-shm-usage'],
        }
      : {},
  },
});
