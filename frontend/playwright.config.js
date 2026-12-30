import {defineConfig} from '@playwright/test';
export default defineConfig({
  testDir: './tests',
  use: {
    baseURL: 'http://127.0.0.1:18765',
    launchOptions: {executablePath: process.env.CHROMIUM_PATH || '/usr/bin/chromium'},
    headless: true
  },
  webServer: {
    command: '../.venv/bin/python ../tests/dashboard_fixture.py',
    url: 'http://127.0.0.1:18765',
    reuseExistingServer: false,
    timeout: 15000
  }
});
