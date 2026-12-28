// Optional live check of the production console against the disposable MySQL fixture.
import { createRequire } from "node:module";
import { join } from "node:path";
import { mkdir } from "node:fs/promises";
const web = createRequire(new URL("../../../../../web/package.json", import.meta.url));
const { chromium, expect } = web("@playwright/test");

export async function verifyAuditConsole(origin, cookie) {
  const channel = process.env.VEILWAY_TEST_BROWSER_CHANNEL;
  const browser = await chromium.launch(channel ? { channel } : {});
  try {
    const context = await browser.newContext({
      ignoreHTTPSErrors: true, locale: "zh-CN", viewport: { width: 1440, height: 970 },
    });
    const split = cookie.indexOf("=");
    await context.addCookies([{ name: cookie.slice(0, split), value: cookie.slice(split + 1), url: origin }]);
    const page = await context.newPage();
    page.setDefaultTimeout(8000);
    await page.addInitScript(() => localStorage.setItem("veilway.locale", "zh-CN"));
    const capture = async name => {
      const output = process.env.VEILWAY_TEST_SCREENSHOTS;
      if (!output) return;
      await mkdir(output, { recursive: true });
      await page.screenshot({ path: join(output, name + ".png"), animations: "disabled" });
    };
    await page.goto(origin + "/activity?stream=operations");
    const audit = page.getByRole("region", { name: "操作审计" });
    await expect(audit.getByText("未发送到上游").first()).toBeVisible();
    if (process.env.VEILWAY_MYSQL_SCENARIO === "demo") {
      await audit.getByRole("button", { name: "操作", exact: true }).click();
      await audit.getByRole("option", {name: "SQL 请求", exact:true}).click();
      const row = audit.locator("details").filter({hasText: "orders.private_note"}).first();
      await row.locator("summary").click();
      await expect(row.getByText("RESOURCE_DENIED", {exact:true})).toBeVisible();
      await expect(row).toContainText("未发送到上游");
      await expect(audit.getByText("执行成功", { exact: true }).first()).toBeVisible();
      await expect(audit).not.toContainText("internal-only");
      await page.evaluate(() => document.fonts.ready);
      await capture("orders-denied");
      return;
    }
    await audit.getByRole("button", { name: "原因码" }).click();
    await audit.getByRole("option", { name: /WRITE_DENIED/ }).click();
    await audit.getByText("未发送到上游").first().click();
    await expect(audit.getByText(/禁止写入.*WRITE_DENIED/).first()).toBeVisible();
    await expect(audit).not.toContainText(/guard-private-value|已付款|internal-only|UPDATE orders/i);
    await capture("mysql-operation-audit");
    await audit.getByRole("button", { name: "查看连接" }).first().click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("tab", { name: "操作审计" }).click();
    await expect(dialog.getByText("未发送到上游").first()).toBeVisible();
    await page.goto(origin + "/applications");
    await expect(page.getByText(/只读已生效/).first()).toBeVisible();
    await page.getByRole("button", { name: "Root read-only 的更多操作" }).click();
    await page.getByRole("button", { name: "编辑", exact: true }).click();
    await dialog.getByRole("tab", { name: "访问策略" }).click();
    await dialog.getByRole("button", { name: "从已保存的连接加载表" }).click();
    await dialog.locator("summary").filter({ hasText: "orders" }).first().click();
    await expect(dialog.getByRole("checkbox", { name: "id", exact: true })).toBeChecked();
    await expect(dialog.getByRole("checkbox", { name: "newly_created" })).not.toBeChecked();
    await capture("mysql-read-policy");
    console.log("PASS: live console, scoped query decisions, connection detail and saved MySQL catalog");
  } finally {
    await browser.close();
  }
}

// The browser runs against the same disposable gateway as the OpenSSH client.
export async function sshConsole(origin, cookie) {
  const channel = process.env.VEILWAY_TEST_BROWSER_CHANNEL;
  const browser = await chromium.launch(channel ? { channel } : {});
  const context = await browser.newContext({
    ignoreHTTPSErrors: true, locale: "zh-CN", viewport: { width: 1440, height: 1060 },
  });
  const split = cookie.indexOf("=");
  await context.addCookies([{ name: cookie.slice(0, split), value: cookie.slice(split + 1), url: origin }]);
  const page = await context.newPage();
  page.setDefaultTimeout(8000);
  const capture = async name => {
    const output = process.env.VEILWAY_TEST_SCREENSHOTS;
    if (!output) return;
    await mkdir(output, { recursive: true });
    await page.screenshot({ path: join(output, name + ".png"), animations: "disabled" });
  };
  return {
    async approve() {
      await page.goto(origin + "/activity?stream=operations");
      const entry = page.getByRole("article").filter({ hasText: "SSH controlled" });
      await expect(entry.getByText("模型不可用", { exact: false })).toBeVisible();
      await capture("ssh-approval");
      await entry.getByRole("button", { name: "允许一次" }).click();
      await expect(entry).toHaveCount(0);
    },
    async verifyReplay() {
      await page.reload();
      await page.locator("summary").filter({ hasText: "单次批准" }).first().click();
      await page.getByRole("button", { name: "查看连接" }).first().click();
      const dialog = page.getByRole("dialog");
      await expect(dialog.getByText("受控终端审核摘要")).toBeVisible();
      await capture("ssh-review-summary");
      await dialog.getByRole("tab", { name: /终端回放/ }).click();
      await dialog.getByRole("slider").press("End");
      await expect(dialog.locator("pre")).toContainText("diagnostic result");
      await expect(dialog.locator("pre")).toContainText(/Denied by (?:policy|permission template)/);
      await expect(dialog.getByText("80×24")).toBeVisible();
      await capture("ssh-terminal-replay");
      const download = page.waitForEvent("download");
      await dialog.getByRole("link", { name: /[.]cast/ }).click();
      const file = await download;
      expect(await file.failure()).toBeNull();
      if (process.env.VEILWAY_TEST_SCREENSHOTS) {
        await file.saveAs(join(process.env.VEILWAY_TEST_SCREENSHOTS, "ssh-terminal.cast"));
      }
    },
    close: () => browser.close(),
  };
}
