import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { expect, test } from '@playwright/test';

let workspaceDir = '';
let baseUrl = '';
let serverProc: ChildProcess | null = null;

function resolveReconBin(): string {
  if (process.env.RECON_BIN) {
    return process.env.RECON_BIN;
  }
  const ext = process.platform === 'win32' ? '.exe' : '';
  return path.resolve(process.cwd(), `../target/debug/recon${ext}`);
}

async function startEphemeralReconServer(): Promise<string> {
  const bin = resolveReconBin();
  if (!fs.existsSync(bin)) {
    throw new Error(`recon binary not found at ${bin}; run cargo build --bin recon first`);
  }

  workspaceDir = fs.mkdtempSync(path.join(os.tmpdir(), 'recon-playwright-'));
  fs.mkdirSync(path.join(workspaceDir, 'proto'), { recursive: true });
  fs.writeFileSync(
    path.join(workspaceDir, 'proto/greeter.proto'),
    `syntax = "proto3";
package demo;
service Greeter {
  rpc SayHello (HelloReq) returns (HelloReply);
}
message HelloReq { string name = 1; }
message HelloReply { string message = 1; }
`,
    'utf8',
  );

  execFileSync(bin, ['--workspace', workspaceDir, 'init', '--demo', '--format', 'json'], {
    stdio: 'pipe',
  });

  return await new Promise<string>((resolve, reject) => {
    const child = spawn(bin, ['--workspace', workspaceDir, 'ui', '--port', '0', '--no-open'], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    serverProc = child;

    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error('Timed out waiting for recon ui server port'));
      }
    }, 15_000);

    const onOutput = (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      const match = /http:\/\/127\.0\.0\.1:\d+/.exec(text);
      if (match && !settled) {
        settled = true;
        clearTimeout(timer);
        resolve(match[0]);
      }
    };

    child.stdout?.on('data', onOutput);
    child.stderr?.on('data', onOutput);
    child.on('exit', (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`recon ui exited unexpectedly with code ${code}`));
      }
    });
  });
}

test.describe('Recon End-to-End UI Suite', () => {
  test.beforeAll(async () => {
    baseUrl = await startEphemeralReconServer();
  });

  test.afterAll(async () => {
    if (serverProc) {
      serverProc.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 200));
    }
    if (workspaceDir && fs.existsSync(workspaceDir)) {
      fs.rmSync(workspaceDir, { recursive: true, force: true });
    }
  });

  test('executes HTTP request, enforces Outbound Secret Firewall, and verifies Zero-PII Airlock', async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.goto(baseUrl, { waitUntil: 'networkidle' });

    // 1. Verify workspace & protobuf code route discovery
    await expect(page.getByRole('button', { name: /List Students/i })).toBeVisible();
    await expect(page.getByText('/demo.Greeter/SayHello')).toBeVisible();

    // 2. Send List Students & verify 200 response + assertions + Flight Log
    await page.getByRole('button', { name: 'Send', exact: true }).click();
    await expect(page.getByText('status == 200')).toBeVisible();
    await expect(page.getByText('jsonpath $.students[0].program == MDiv')).toBeVisible();
    await expect(page.locator('.cm-content')).toContainText('Elena Vance-Original');

    // 3. Switch to AI Airlock tab & prove zero raw PII exposure
    await page.getByRole('button', { name: /AI Airlock/i }).click();
    await expect(page.getByText('ZERO-PII VERIFIED')).toBeVisible();
    await expect(page.locator('.cm-content')).not.toContainText('elena.original@westminster.edu');
    await expect(page.locator('.cm-content')).not.toContainText('123-45-6789');

    // 4. Outbound Secret Leak Firewall blocks Stripe Prod Key Leak Check
    await page.getByRole('button', { name: /Stripe Prod Key Leak Check/i }).click();
    await page.getByRole('button', { name: 'Send', exact: true }).click();
    await expect(page.getByText('Outbound Secret Leak Blocked Pre-Flight')).toBeVisible();
    await page.getByRole('button', { name: 'Keep Blocked' }).click();
    await expect(page.getByText('Outbound Secret Leak Blocked Pre-Flight')).toBeHidden();

    expect(pageErrors).toEqual([]);
  });

  test('runs all 4 Protocols Studio tabs (SSE/AI, WebSocket, GraphQL, Zero-protoc gRPC), Studio, and theme switcher', async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.goto(baseUrl, { waitUntil: 'networkidle' });

    // Open Protocols Studio
    await page.getByRole('button', { name: 'Protocols' }).click();
    await expect(page.getByText('Protocols Studio')).toBeVisible();

    // 1. SSE / AI Stream
    await page.getByRole('button', { name: /Stream SSE/i }).click();
    await expect(page.getByText('openai')).toBeVisible();
    await expect(page.getByText(/Zero-Leak/i)).toBeVisible();
    await expect(page.getByText(/Recon live stream \(local\):/)).toBeVisible();
    await expect(page.getByText('elena@westminster.edu')).toHaveCount(0);

    // 2. WebSocket live connect -> send -> echoed Airlock frame -> disconnect
    await page.getByRole('button', { name: 'WebSocket' }).click();
    await page.getByRole('button', { name: 'Connect' }).click();
    await expect(page.getByRole('button', { name: 'Disconnect' })).toBeVisible();
    await page.getByRole('button', { name: 'Send Frame' }).click();
    await expect(page.getByText('SENT', { exact: true }).first()).toBeVisible();
    await expect(page.getByText('RECV', { exact: true }).first()).toBeVisible();
    await page.getByRole('button', { name: 'Disconnect' }).click();
    await expect(page.getByRole('button', { name: 'Connect' })).toBeVisible();

    // 3. GraphQL Introspect + Execute Query
    await page.getByRole('button', { name: 'GraphQL' }).click();
    await page.getByRole('button', { name: /Introspect Schema/i }).click();
    await expect(page.getByText('SCHEMA EXPLORER')).toBeVisible();
    await expect(page.getByText('students').first()).toBeVisible();
    await page.getByRole('button', { name: /Execute Query/i }).click();
    await expect(page.getByText(/Zero-Leak Verified/i)).toBeVisible();

    // 4. Native Zero-protoc gRPC .proto schema inspector
    await page.getByRole('button', { name: /gRPC/i }).click();
    await page.getByRole('button', { name: /Inspect \.proto/i }).click();
    await expect(page.locator('select').filter({ hasText: 'demo.Greeter' })).toBeVisible();
    await expect(page.locator('select').filter({ hasText: 'SayHello [unary]' })).toBeVisible();

    await page.keyboard.press('Escape');
    await expect(page.getByText('Protocols Studio')).toBeHidden();

    // Freeze-to-Mock & Shadow Studio modal opens & closes cleanly
    await page.getByRole('button', { name: 'Studio', exact: true }).click();
    await expect(page.getByText('Freeze-to-Mock & Shadow Studio')).toBeVisible();
    await page.mouse.click(5, 5);
    await expect(page.getByText('Freeze-to-Mock & Shadow Studio')).toBeHidden();

    // Theme switcher toggles html[data-theme="light"] and back to "dark"
    const themeBtn = page.getByTitle('Toggle Obsidian / Daylight theme');
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await themeBtn.click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await themeBtn.click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');

    expect(pageErrors).toEqual([]);
  });
});
