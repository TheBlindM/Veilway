#!/usr/bin/env node
import assert from 'node:assert/strict'
import { mkdir, readFile, stat } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = dirname(fileURLToPath(import.meta.url))
const repoRoot = resolve(__dirname, '..')
const webRequire = createRequire(join(repoRoot, 'web', 'package.json'))
const { chromium } = webRequire('@playwright/test')

const ASSETS_DIR = join(repoRoot, 'docs', 'assets')
const ICONS_DIR = join(repoRoot, 'web', 'src', 'assets', 'application-icons')

const VIEWPORT = { width: 1280, height: 620 }
const SCALE = 2

function readPngDimensions(buf) {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
  assert.equal(buf.subarray(0, 8).equals(sig), true, 'Invalid PNG signature')
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
  }
}

async function dataUri(filePath, mime) {
  const raw = await readFile(filePath)
  return `data:${mime};base64,${raw.toString('base64')}`
}

function buildHtml(copy, icons) {
  return `<!DOCTYPE html>
<html lang="${copy.lang}">
<head>
<meta charset="utf-8" />
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    width: 1280px;
    height: 620px;
    overflow: hidden;
    background: #F8FAFC;
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "Inter", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
    color: #0F172A;
    -webkit-font-smoothing: antialiased;
  }

  .canvas {
    position: relative;
    width: 1280px;
    height: 620px;
    padding: 44px 44px;
    background:
      radial-gradient(540px 360px at 50% 50%, rgba(37, 99, 235, 0.08), transparent 72%),
      linear-gradient(180deg, #F9FBFE 0%, #F1F5F9 100%);
    display: flex;
    align-items: center;
    justify-content: center;
  }

  .canvas::before {
    content: "";
    position: absolute;
    inset: 0;
    background-image: radial-gradient(rgba(100, 116, 139, 0.15) 1.1px, transparent 1.1px);
    background-size: 24px 24px;
    mask-image: radial-gradient(ellipse 84% 80% at 50% 50%, #000 50%, transparent 100%);
    pointer-events: none;
  }

  .stage {
    position: relative;
    z-index: 2;
    width: 1192px;
    height: 532px;
    display: grid;
    grid-template-columns: 316px 116px 432px 104px 224px;
    align-items: center;
  }

  /* LEFT: Agent Workstation */
  .workstation {
    height: 492px;
    background: rgba(255, 255, 255, 0.92);
    border: 1.5px solid #CBD5E1;
    border-radius: 24px;
    padding: 24px 22px;
    box-shadow: 0 18px 36px -16px rgba(15, 23, 42, 0.08), inset 0 1px 0 #FFFFFF;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }

  .zone-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .zone-title {
    font-size: 19px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: #0F172A;
  }
  .no-secret-pill {
    font-size: 12.5px;
    font-weight: 700;
    padding: 4px 10px;
    border-radius: 999px;
    background: #FEF2F2;
    border: 1px solid #FECACA;
    color: #DC2626;
    white-space: nowrap;
  }

  .ws-block {
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 16px;
    padding: 16px 16px;
  }
  .ws-block-title {
    font-size: 16px;
    font-weight: 700;
    color: #0F172A;
    margin-bottom: 6px;
  }
  .ws-block-sub {
    font-size: 13.5px;
    font-weight: 500;
    color: #64748B;
  }
  .cli-tags {
    display: flex;
    flex-wrap: nowrap;
    gap: 5px;
    margin-top: 10px;
  }
  .cli-tag {
    font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, monospace;
    font-size: 12px;
    font-weight: 600;
    padding: 3px 6.5px;
    border-radius: 7px;
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    color: #1E293B;
    white-space: nowrap;
  }

  .ws-arrow {
    text-align: center;
    font-size: 13px;
    font-weight: 700;
    color: #64748B;
    letter-spacing: 0.01em;
  }

  .tunnel-box {
    background: linear-gradient(145deg, #0F172A 0%, #1E293B 100%);
    border-radius: 16px;
    padding: 16px 17px;
    color: #F8FAFC;
    border: 1px solid #334155;
    box-shadow: 0 10px 20px -8px rgba(15, 23, 42, 0.3);
  }
  .tunnel-title {
    font-family: ui-monospace, SFMono-Regular, "SF Mono", monospace;
    font-size: 15.5px;
    font-weight: 700;
    color: #93C5FD;
    margin-bottom: 5px;
  }
  .tunnel-sub {
    font-size: 13px;
    font-weight: 500;
    color: #CBD5E1;
  }

  /* BRIDGES */
  .bridge {
    position: relative;
    height: 532px;
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .bridge svg {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    overflow: visible;
  }
  .dpop-badge {
    position: relative;
    z-index: 3;
    transform: translateY(58px);
    background: #0F172A;
    border: 1.5px solid #3B82F6;
    border-radius: 12px;
    padding: 7px 11px;
    text-align: center;
    box-shadow: 0 8px 20px rgba(37, 99, 235, 0.22);
    white-space: nowrap;
  }
  .dpop-top {
    font-family: ui-monospace, SFMono-Regular, monospace;
    font-size: 12.5px;
    font-weight: 800;
    color: #93C5FD;
  }
  .dpop-sub {
    font-size: 11.5px;
    font-weight: 600;
    color: #F8FAFC;
    margin-top: 1px;
  }

  /* CENTER: Veilway Gateway */
  .gateway {
    height: 520px;
    background: linear-gradient(165deg, #0B1120 0%, #111827 60%, #0F172A 100%);
    border: 2px solid #2563EB;
    border-radius: 26px;
    padding: 26px 26px 22px;
    color: #F8FAFC;
    box-shadow:
      0 0 0 7px rgba(37, 99, 235, 0.11),
      0 26px 50px -16px rgba(15, 23, 42, 0.45);
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }

  .gw-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding-bottom: 16px;
    border-bottom: 1px solid rgba(148, 163, 184, 0.18);
  }
  .gw-brand {
    display: flex;
    align-items: center;
    gap: 13px;
  }
  .gw-logo {
    width: 46px;
    height: 46px;
    border-radius: 13px;
    background: linear-gradient(145deg, #1E293B, #090D16);
    border: 1px solid rgba(96, 165, 250, 0.45);
    display: grid;
    place-items: center;
    box-shadow: 0 4px 14px rgba(37, 99, 235, 0.28);
  }
  .gw-logo svg {
    width: 30px;
    height: 30px;
  }
  .gw-name {
    font-size: 21px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: #FFFFFF;
  }
  .sealed-tag {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 6px 12px;
    border-radius: 999px;
    background: rgba(16, 185, 129, 0.16);
    border: 1px solid rgba(52, 211, 153, 0.42);
    color: #6EE7B7;
    font-size: 13px;
    font-weight: 700;
    white-space: nowrap;
  }

  .pillars {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .pillar {
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 15px 16px;
    border-radius: 16px;
    background: rgba(30, 41, 59, 0.72);
    border: 1px solid rgba(148, 163, 184, 0.2);
  }
  .pillar.highlight {
    background: linear-gradient(135deg, rgba(30, 58, 138, 0.48), rgba(30, 41, 59, 0.8));
    border-color: rgba(96, 165, 250, 0.45);
  }
  .pillar-icon {
    width: 40px;
    height: 40px;
    border-radius: 11px;
    display: grid;
    place-items: center;
    flex-shrink: 0;
  }
  .pillar-icon.amber {
    background: rgba(245, 158, 11, 0.16);
    border: 1px solid rgba(251, 191, 36, 0.38);
    color: #FCD34D;
  }
  .pillar-icon.blue {
    background: rgba(59, 130, 246, 0.22);
    border: 1px solid rgba(147, 197, 253, 0.42);
    color: #93C5FD;
  }
  .pillar-icon.teal {
    background: rgba(20, 184, 166, 0.18);
    border: 1px solid rgba(94, 234, 212, 0.38);
    color: #5EEAD4;
  }
  .pillar-title {
    font-size: 16.5px;
    font-weight: 700;
    color: #FFFFFF;
    margin-bottom: 3px;
  }
  .pillar-sub {
    font-size: 13.5px;
    font-weight: 500;
    color: #CBD5E1;
  }

  .storage-bar {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 10px;
    padding: 11px 14px;
    border-radius: 13px;
    background: rgba(9, 13, 22, 0.72);
    border: 1px solid rgba(148, 163, 184, 0.2);
    font-size: 13px;
    font-weight: 600;
    color: #94A3B8;
    white-space: nowrap;
  }
  .storage-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: #3B82F6;
  }

  /* RIGHT: Upstream Targets */
  .upstreams {
    height: 492px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
  .proto-card {
    height: 84px;
    background: rgba(255, 255, 255, 0.95);
    border: 1.5px solid #CBD5E1;
    border-radius: 18px;
    padding: 0 18px;
    display: flex;
    align-items: center;
    gap: 14px;
    box-shadow: 0 8px 20px -10px rgba(15, 23, 42, 0.08), inset 0 1px 0 #FFFFFF;
  }
  .proto-icon {
    width: 44px;
    height: 44px;
    border-radius: 12px;
    display: grid;
    place-items: center;
    flex-shrink: 0;
  }
  .proto-icon img, .proto-icon svg {
    width: 26px;
    height: 26px;
    object-fit: contain;
  }
  .proto-name {
    font-size: 17px;
    font-weight: 700;
    color: #0F172A;
    letter-spacing: -0.01em;
    white-space: nowrap;
  }
</style>
</head>
<body>
  <div class="canvas">
    <section class="stage">
      <!-- Left: Agent Workstation -->
      <div class="workstation">
        <div class="zone-header">
          <span class="zone-title">${copy.wsTitle}</span>
          <span class="no-secret-pill">✕ ${copy.noSecret}</span>
        </div>

        <div class="ws-block">
          <div class="ws-block-title">Coding Agent</div>
          <div class="ws-block-sub">Claude Code · Codex · Cursor</div>
        </div>

        <div class="ws-block">
          <div class="ws-block-title">${copy.nativeClients}</div>
          <div class="cli-tags">
            <span class="cli-tag">psql</span>
            <span class="cli-tag">mysql</span>
            <span class="cli-tag">redis</span>
            <span class="cli-tag">curl</span>
            <span class="cli-tag">ssh</span>
          </div>
        </div>

        <div class="ws-arrow">↓ 127.0.0.1 ${copy.loopback} ↓</div>

        <div class="tunnel-box">
          <div class="tunnel-title">@veilway/agent</div>
          <div class="tunnel-sub">${copy.tunnelSub}</div>
        </div>
      </div>

      <!-- Left Bridge -->
      <div class="bridge">
        <svg viewBox="0 0 116 532" fill="none">
          <defs>
            <linearGradient id="pipeL" x1="0" y1="430" x2="116" y2="266" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stop-color="#38BDF8" />
              <stop offset="100%" stop-color="#2563EB" />
            </linearGradient>
          </defs>
          <path d="M 0 430 C 58 430, 54 266, 116 266" stroke="rgba(37, 99, 235, 0.16)" stroke-width="11" stroke-linecap="round" />
          <path d="M 0 430 C 58 430, 54 266, 116 266" stroke="url(#pipeL)" stroke-width="3.5" stroke-linecap="round" />
          <circle cx="3" cy="430" r="5" fill="#38BDF8" />
          <circle cx="113" cy="266" r="5.5" fill="#3B82F6" />
        </svg>
        <div class="dpop-badge">
          <div class="dpop-top">HTTPS / WSS</div>
          <div class="dpop-sub">ES256 DPoP</div>
        </div>
      </div>

      <!-- Center: Veilway Gateway -->
      <div class="gateway">
        <div class="gw-head">
          <div class="gw-brand">
            <span class="gw-logo">
              <svg viewBox="0 0 32 32" fill="none">
                <path d="M6.2 8.2H11.4L14.7 18V24.2H11.6L6.2 8.2Z" fill="#FAFAFA" />
                <path d="M25.8 8.2H20.6L17.3 18V24.2H20.4L25.8 8.2Z" fill="#FAFAFA" />
                <path d="M16 7.6L18.15 11.1L16 14.6L13.85 11.1Z" fill="#3B82F6" />
              </svg>
            </span>
            <span class="gw-name">${copy.gwName}</span>
          </div>
          <span class="sealed-tag">🔒 ${copy.sealed}</span>
        </div>

        <div class="pillars">
          <div class="pillar">
            <span class="pillar-icon amber">
              <svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            </span>
            <div>
              <div class="pillar-title">${copy.p1Title}</div>
              <div class="pillar-sub">${copy.p1Sub}</div>
            </div>
          </div>

          <div class="pillar highlight">
            <span class="pillar-icon blue">
              <svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
            </span>
            <div>
              <div class="pillar-title">${copy.p2Title}</div>
              <div class="pillar-sub">${copy.p2Sub}</div>
            </div>
          </div>

          <div class="pillar">
            <span class="pillar-icon teal">
              <svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>
            </span>
            <div>
              <div class="pillar-title">${copy.p3Title}</div>
              <div class="pillar-sub">${copy.p3Sub}</div>
            </div>
          </div>
        </div>

        <div class="storage-bar">
          <span class="storage-dot"></span>
          <span>${copy.storageBar}</span>
        </div>
      </div>

      <!-- Right Fan-Out -->
      <div class="bridge">
        <svg viewBox="0 0 104 532" fill="none">
          <defs>
            <linearGradient id="pipeR" x1="0" y1="266" x2="104" y2="266" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stop-color="#3B82F6" />
              <stop offset="100%" stop-color="#0D9488" />
            </linearGradient>
          </defs>
          <!-- 5 Upstream card centers inside 492px box centered in 532px stage (top offset 20px): y = 62, 164, 266, 368, 470 -->
          <path d="M 0 226 C 52 226, 50 62, 104 62" stroke="url(#pipeR)" stroke-width="3" stroke-linecap="round" />
          <path d="M 0 246 C 52 246, 50 164, 104 164" stroke="url(#pipeR)" stroke-width="3" stroke-linecap="round" />
          <path d="M 0 266 C 52 266, 50 266, 104 266" stroke="url(#pipeR)" stroke-width="3" stroke-linecap="round" />
          <path d="M 0 286 C 52 286, 50 368, 104 368" stroke="url(#pipeR)" stroke-width="3" stroke-linecap="round" />
          <path d="M 0 306 C 52 306, 50 470, 104 470" stroke="url(#pipeR)" stroke-width="3" stroke-linecap="round" />

          <circle cx="2" cy="226" r="4.5" fill="#60A5FA" />
          <circle cx="2" cy="246" r="4.5" fill="#60A5FA" />
          <circle cx="2" cy="266" r="4.5" fill="#60A5FA" />
          <circle cx="2" cy="286" r="4.5" fill="#60A5FA" />
          <circle cx="2" cy="306" r="4.5" fill="#60A5FA" />

          <circle cx="101" cy="62" r="4.5" fill="#3166A6" />
          <circle cx="101" cy="164" r="4.5" fill="#087C86" />
          <circle cx="101" cy="266" r="4.5" fill="#C63248" />
          <circle cx="101" cy="368" r="4.5" fill="#5D64BE" />
          <circle cx="101" cy="470" r="4.5" fill="#42637F" />
        </svg>
      </div>

      <!-- Right: 5 Clean Protocol Cards -->
      <div class="upstreams">
        <div class="proto-card">
          <span class="proto-icon" style="background:rgba(49,102,166,0.12)">
            <img src="${icons.postgres}" alt="PostgreSQL" />
          </span>
          <span class="proto-name">PostgreSQL</span>
        </div>

        <div class="proto-card">
          <span class="proto-icon" style="background:rgba(8,124,134,0.12)">
            <img src="${icons.mysql}" alt="MySQL" style="border-radius:4px" />
          </span>
          <span class="proto-name">MySQL</span>
        </div>

        <div class="proto-card">
          <span class="proto-icon" style="background:rgba(198,50,72,0.12)">
            <img src="${icons.redis}" alt="Redis" />
          </span>
          <span class="proto-name">Redis</span>
        </div>

        <div class="proto-card">
          <span class="proto-icon" style="background:rgba(93,100,190,0.13);color:#5D64BE">
            <svg viewBox="0 0 24 24" fill="none">
              <circle cx="12" cy="12" r="9.5" fill="currentColor" />
              <path d="M3.5 12h17M12 3.1c2.4 2.3 3.6 5.3 3.6 8.9s-1.2 6.6-3.6 8.9c-2.4-2.3-3.6-5.3-3.6-8.9s1.2-6.6 3.6-8.9Z" stroke="#FFFFFF" stroke-width="1.4" />
            </svg>
          </span>
          <span class="proto-name">HTTP / API</span>
        </div>

        <div class="proto-card">
          <span class="proto-icon" style="background:rgba(66,99,127,0.13);color:#42637F">
            <svg viewBox="0 0 24 24" fill="none">
              <rect x="2.5" y="4.5" width="19" height="15" rx="4" fill="currentColor" />
              <path d="m7 9 3 3-3 3m6 0h4" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
          </span>
          <span class="proto-name">SSH</span>
        </div>
      </div>
    </section>
  </div>
</body>
</html>`
}

const COPY_ZH = {
  lang: 'zh-CN',
  filename: 'architecture-zh.png',
  wsTitle: 'Agent 工作站',
  noSecret: '零明文凭据',
  nativeClients: '原生客户端直连',
  loopback: '本地回环',
  tunnelSub: 'P-256 设备身份 · 本地隧道',
  gwName: 'Veilway 网关',
  sealed: '凭据封存区',
  p1Title: '通道与策略护栏',
  p1Sub: 'SFTP / 转发开关 · 撤权秒断',
  p2Title: '凭据代填与动态签发',
  p2Sub: '加密凭证库 · Vault 5m SSH CA',
  p3Title: '只读旁路审计与录制',
  p3Sub: '实时活动流 · 终端回放 (不录击键)',
  storageBar: 'SQLite + .vwrec 加密单卷 · 零外部依赖',
}

const COPY_EN = {
  lang: 'en',
  filename: 'architecture-en.png',
  wsTitle: 'Workstation',
  noSecret: 'Zero Secrets',
  nativeClients: 'Native Clients',
  loopback: 'Loopback',
  tunnelSub: 'P-256 Identity · Local Tunnel',
  gwName: 'Veilway',
  sealed: 'Secrets Sealed',
  p1Title: 'Channel & Policy Guardrails',
  p1Sub: 'SFTP / Forwarding · 1s Revocation',
  p2Title: 'Secret Injection & SSH CA',
  p2Sub: 'Encrypted Store · Vault 5m SSH CA',
  p3Title: 'Passive Audit & Replay',
  p3Sub: 'Live SSE Feed · Output-Only Casts',
  storageBar: 'SQLite + .vwrec Single Volume · Zero Deps',
}

async function main() {
  await mkdir(ASSETS_DIR, { recursive: true })
  const icons = {
    postgres: await dataUri(join(ICONS_DIR, 'postgresql.svg'), 'image/svg+xml'),
    mysql: await dataUri(join(ICONS_DIR, 'mysql.png'), 'image/png'),
    redis: await dataUri(join(ICONS_DIR, 'redis.svg'), 'image/svg+xml'),
  }

  const browser = await chromium.launch({ headless: true })
  try {
    const context = await browser.newContext({
      viewport: VIEWPORT,
      deviceScaleFactor: SCALE,
      colorScheme: 'light',
    })
    const page = await context.newPage()
    const errors = []
    page.on('pageerror', (e) => errors.push(e.message))

    for (const variant of [COPY_ZH, COPY_EN]) {
      await page.setContent(buildHtml(variant, icons), { waitUntil: 'load' })
      const outPath = join(ASSETS_DIR, variant.filename)
      await page.screenshot({ path: outPath, fullPage: false })
      const raw = await readFile(outPath)
      const dims = readPngDimensions(raw)
      const st = await stat(outPath)
      assert.equal(dims.width, VIEWPORT.width * SCALE)
      assert.equal(dims.height, VIEWPORT.height * SCALE)
      console.log(`Rendered ${variant.filename}: ${dims.width}x${dims.height} (${(st.size / 1024).toFixed(1)} KB)`)
    }
    assert.deepEqual(errors, [])
  } finally {
    await browser.close()
  }
}

await main()
