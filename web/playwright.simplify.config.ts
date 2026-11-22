import { defineConfig, devices } from '@playwright/test'

export default defineConfig({
  testDir: './tests/live',
  outputDir: './test-results/live',
  fullyParallel: false,
  forbidOnly: true,
  retries: 0,
  workers: 1,
  timeout: 120_000,
  reporter: 'list',
  // This suite handles disposable but real credentials: keep them out of
  // traces, screenshots, videos, and reports with serialized network bodies.
  use: { trace: 'off', screenshot: 'off', video: 'off' },
  projects: [{ name: 'chromium-live', use: { ...devices['Desktop Chrome'], channel: 'chrome' } }],
})
