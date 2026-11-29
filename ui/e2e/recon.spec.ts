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

    // 3b. Phase 6: Sandboxed Rhai post_script assertion + Script Output ribbon
    await page.getByRole('button', { name: /^Scripts/i }).click();
    await page
      .getByPlaceholder(/\/\/ Post-Response Rhai/i)
      .fill('expect(res.status == 200, "rhai ok"); log("e2e script ran");');
    await page.getByRole('button', { name: 'Send', exact: true }).click();
    await expect(page.getByText('script: rhai ok')).toBeVisible();
    await expect(page.getByText('e2e script ran', { exact: true })).toBeVisible();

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

    // Phase 5: Auth & Secrets Vault (Age Vault Zero-Plaintext + OAuth2 Sandbox + AWS SigV4 Preview)
    await page.getByRole('button', { name: 'Vault', exact: true }).click();
    await expect(page.getByText('Auth & Secrets Vault')).toBeVisible();

    await page.getByRole('button', { name: 'Initialize Vault' }).click();
    await expect(page.getByText('Vault Secrets (0)')).toBeVisible();

    await page.getByPlaceholder('Secret Key (e.g. STRIPE_TEAM_KEY)').fill('STRIPE_TEAM_KEY');
    await page.getByPlaceholder('Secret Value (encrypted locally)').fill('sk_test_e2e_secret_000');
    await page.getByRole('button', { name: 'Save to Vault' }).click();
    await expect(page.getByText('age://STRIPE_TEAM_KEY')).toBeVisible();
    await expect(page.getByText(/Team Recipients/)).toBeVisible();
    expect(await page.textContent('body')).not.toContain('sk_test_e2e_secret_000');

    await page.getByRole('button', { name: 'OAuth 2.0 / OIDC' }).click();
    await page.getByRole('button', { name: 'Acquire Token' }).click();
    await expect(page.getByText('sandbox-demo')).toBeVisible();

    const [popup] = await Promise.all([
      page.waitForEvent('popup'),
      page.getByRole('button', { name: 'Start PKCE Login' }).click(),
    ]);
    await popup.waitForLoadState('domcontentloaded');
    await expect(page.getByText('sandbox-pkce')).toBeVisible({ timeout: 10_000 });
    await popup.close();
    expect(await page.textContent('body')).not.toContain('recon_sandbox_tok_');

    await page.getByRole('button', { name: 'SigV4 & HMAC' }).click();
    await page.getByRole('button', { name: 'Preview Signature' }).click();
    await expect(page.getByText(/Authorization:\s*AWS4-HMAC-SHA256/)).toBeVisible();

    await page.keyboard.press('Escape');
    await expect(page.getByText('Auth & Secrets Vault')).toBeHidden();

    // Multi-tab workbench + dirty tracking + close
    await expect(page.getByRole('tab')).toHaveCount(1);
    await page.getByRole('button', { name: /Stripe Prod Key Leak Check/i }).click();
    await expect(page.getByRole('tab')).toHaveCount(2);
    await page.getByRole('button', { name: 'New tab' }).click();
    await expect(page.getByRole('tab')).toHaveCount(3);
    await page.getByPlaceholder('Request name').fill('Draft Healthcheck');
    await expect(
      page.locator('[role="tab"][aria-selected="true"] [data-dirty="true"]')
    ).toBeVisible();
    await page.getByRole('tab').first().click();
    await page.getByRole('tab', { name: /Draft Healthcheck/i }).click();
    await expect(page.getByPlaceholder('Request name')).toHaveValue('Draft Healthcheck');
    await page
      .getByRole('tab', { name: /Draft Healthcheck/i })
      .getByRole('button', { name: 'Close tab' })
      .click();
    await expect(page.getByRole('tab')).toHaveCount(2);

    // Resizable split panes persist splitRatio in localStorage
    const splitter = page.getByRole('separator', {
      name: 'Resize request and response panes',
    });
    await expect(splitter).toBeVisible();
    const box = await splitter.boundingBox();
    expect(box).not.toBeNull();
    if (box) {
      await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
      await page.mouse.down();
      await page.mouse.move(box.x - 40, box.y + box.height / 2, { steps: 5 });
      await page.mouse.up();
    }
    const splitVal = await page.evaluate(() =>
      window.localStorage.getItem('recon.splitRatio')
    );
    expect(Number(splitVal)).toBeGreaterThanOrEqual(0.28);
    expect(Number(splitVal)).toBeLessThanOrEqual(0.72);

    // Network Settings modal: Cookie Jar + HTTP Proxy
    await page.getByRole('button', { name: 'Network & Cookies' }).click();
    await expect(
      page.getByRole('dialog', { name: /Network, Cookie Jar/i })
    ).toBeVisible();
    await page.getByPlaceholder('Name (e.g. session)').fill('e2e_sid');
    await page.getByPlaceholder('Value').fill('tok123');
    await page.getByRole('button', { name: 'Add Cookie' }).click();
    await expect(page.getByRole('cell', { name: 'e2e_sid', exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Clear All' }).click();
    await expect(page.getByText(/Cookie jar is empty/i)).toBeVisible();
    await page.getByRole('button', { name: 'HTTP Proxy' }).click();
    await page
      .getByPlaceholder('localhost, 127.0.0.1, .internal')
      .fill('localhost, 127.0.0.1');
    await page.getByRole('button', { name: 'Save Network Settings' }).click();
    await expect(page.getByText(/Network settings saved/i)).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(
      page.getByRole('dialog', { name: /Network, Cookie Jar/i })
    ).toBeHidden();

    // Drift & ODCS: SARIF + OpenAPI 3.1 export
    await page.getByRole('button', { name: /Drift & ODCS/i }).click();
    await expect(page.getByRole('button', { name: /Copy SARIF/i })).toBeVisible();
    await page.getByRole('button', { name: /Export OpenAPI 3\.1 YAML/i }).click();
    await expect(
      page.getByPlaceholder(/Export OpenAPI 3\.1 YAML/i)
    ).toHaveValue(/openapi:\s*["']?3\.1\.0["']?/);

    // Workspace Switcher dropdown
    await page.getByRole('button', { name: 'Switch workspace' }).click();
    await expect(page.getByText('Recent Workspaces')).toBeVisible();
    await expect(page.getByLabel('Workspace path')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByLabel('Workspace path')).toBeHidden();

    // Theme switcher toggles html[data-theme="light"] and back to "dark"
    const themeBtn = page.getByTitle('Toggle Obsidian / Daylight theme');
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await themeBtn.click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await themeBtn.click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');

    // Phase 10: Workspace Settings modal
    await page.getByRole('button', { name: 'Workspace Settings' }).click();
    await expect(page.getByRole('dialog', { name: 'Workspace Settings' })).toBeVisible();
    await page.getByRole('button', { name: 'Workspace & Diff' }).click();
    await page.getByLabel('Workspace Name').fill('Phase12 E2E Studio');
    await page.getByRole('button', { name: 'Save Workspace Config' }).click();
    await expect(page.getByText(/Saved \.recon\.toml workspace settings/i)).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByRole('dialog', { name: 'Workspace Settings' })).toBeHidden();

    // Phase 10: Sidebar Duplicate & Delete
    const listStudentsBtn = page.getByRole('button', { name: 'GET List Students', exact: true });
    const listRow = listStudentsBtn.locator('..');
    await listStudentsBtn.hover();
    await listRow.getByRole('button', { name: 'Duplicate request' }).click();
    const copyBtn = page.getByRole('button', {
      name: 'GET List Students (Copy)',
      exact: true,
    });
    await expect(copyBtn).toBeVisible();
    await copyBtn.hover();
    await copyBtn.locator('..').getByRole('button', { name: 'Delete request' }).click();
    await expect(copyBtn).toBeHidden();

    // Phase 10: Code Snippet Drawer
    await listStudentsBtn.click();
    await page.getByRole('button', { name: 'Code', exact: true }).click();
    const snippetDialog = page.getByRole('dialog', { name: 'Export Code Snippet' });
    await expect(snippetDialog).toBeVisible();
    await expect(snippetDialog.locator('pre')).toContainText('curl');
    await snippetDialog.getByRole('button', { name: 'JS fetch' }).click();
    await expect(snippetDialog.locator('pre')).toContainText('fetch(');
    await page.keyboard.press('Escape');
    await expect(snippetDialog).toBeHidden();

    // Phase 10: Binary PNG response preview & Hex dump
    await page.getByRole('button', { name: 'New tab' }).click();
    await page
      .getByPlaceholder('https://api.example.com/v1/... or paste raw curl command')
      .fill(`${baseUrl}/_sandbox/local/v1/badge.png`);
    await page.getByRole('button', { name: 'Send', exact: true }).click();
    await page.getByRole('button', { name: 'Pretty', exact: true }).click();
    await expect(page.locator('img[alt="Response image preview"]')).toBeVisible();
    await page.getByRole('button', { name: 'Hex', exact: true }).click();
    await expect(page.getByText(/89 50 4e 47/i)).toBeVisible();

    // Phase 11: Agent Activity & Approvals Drawer
    await page.getByRole('button', { name: 'Agent Activity & Approvals' }).click();
    await expect(
      page.getByRole('dialog', { name: 'Agent Governance Activity & Approvals' })
    ).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(
      page.getByRole('dialog', { name: 'Agent Governance Activity & Approvals' })
    ).toBeHidden();

    // Phase 12: Airlock Rule Studio & Git Sync Modal
    await page.getByRole('button', { name: /Command…/i }).click();
    await page.getByText('Open Airlock Rule Studio & Compliance Audit').click();
    const airlockDialog = page.getByRole('dialog', {
      name: 'Airlock Rule Studio & Compliance Audit',
    });
    await expect(airlockDialog).toBeVisible();
    await airlockDialog.getByRole('button', { name: 'Add Regex Rule' }).click();
    await airlockDialog.getByRole('button', { name: 'Test Rules' }).click();
    await expect(airlockDialog.locator('pre')).toContainText('[REDACTED:BADGE]');
    await page.keyboard.press('Escape');
    await expect(airlockDialog).toBeHidden();

    await page.getByRole('button', { name: 'Git Sync & Branch Diff' }).click();
    await expect(
      page.getByRole('dialog', { name: 'Git Sync & Branch API Diff' })
    ).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(
      page.getByRole('dialog', { name: 'Git Sync & Branch API Diff' })
    ).toBeHidden();

    expect(pageErrors).toEqual([]);
  });
});
