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

const VIEWPORT = { width: 1440, height: 800 }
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
    width: 1440px;
    height: 800px;
    overflow: hidden;
    background: #F4F7FB;
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
    color: #0F172A;
    -webkit-font-smoothing: antialiased;
  }

  .canvas {
    position: relative;
    width: 1440px;
    height: 800px;
    padding: 26px 32px 26px;
    background:
      radial-gradient(620px 380px at 50% 44%, rgba(37, 99, 235, 0.085), transparent 72%),
      radial-gradient(460px 320px at 86% 48%, rgba(13, 148, 136, 0.065), transparent 70%),
      radial-gradient(420px 300px at 14% 50%, rgba(71, 85, 105, 0.06), transparent 70%),
      linear-gradient(180deg, #F8FAFC 0%, #F1F5F9 100%);
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }

  .canvas::before {
    content: "";
    position: absolute;
    inset: 0;
    background-image: radial-gradient(rgba(100, 116, 139, 0.16) 1px, transparent 1px);
    background-size: 20px 20px;
    mask-image: radial-gradient(ellipse 88% 82% at 50% 50%, #000 55%, transparent 100%);
    pointer-events: none;
  }

  /* Header bar */
  .header {
    position: relative;
    z-index: 3;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 4px;
  }
  .title-group {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .eyebrow-pill {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 5px 11px;
    border-radius: 999px;
    background: #0F172A;
    color: #F8FAFC;
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.01em;
    white-space: nowrap;
    flex-shrink: 0;
    box-shadow: 0 2px 8px rgba(15, 23, 42, 0.14);
  }
  .eyebrow-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #3B82F6;
    box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.28);
  }
  .diagram-title {
    font-size: 18px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: #0F172A;
    white-space: nowrap;
  }
  .diagram-sub {
    font-size: 12.5px;
    color: #64748B;
    font-weight: 500;
    white-space: nowrap;
  }
  .legend-group {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }
  .legend-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 5px 10px;
    border-radius: 999px;
    background: rgba(255, 255, 255, 0.92);
    border: 1px solid #CBD5E1;
    font-size: 11.5px;
    font-weight: 600;
    color: #334155;
    white-space: nowrap;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
  }
  .swatch {
    width: 8px;
    height: 8px;
    border-radius: 999px;
  }

  /* Main 3-zone stage */
  .stage {
    position: relative;
    z-index: 3;
    height: 646px;
    display: grid;
    grid-template-columns: 332px 104px 516px 108px 316px;
    align-items: center;
  }

  /* Zone common headers */
  .zone-shell {
    height: 626px;
    border-radius: 20px;
    display: flex;
    flex-direction: column;
    position: relative;
  }

  /* LEFT ZONE: Agent Workstation */
  .workstation {
    background: rgba(255, 255, 255, 0.88);
    border: 1.5px solid #CBD5E1;
    box-shadow:
      0 14px 32px -12px rgba(15, 23, 42, 0.09),
      inset 0 1px 0 #FFFFFF;
    padding: 18px;
    justify-content: space-between;
  }
  .zone-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 10px;
  }
  .zone-title-wrap {
    display: flex;
    align-items: center;
    gap: 9px;
  }
  .zone-icon {
    width: 30px;
    height: 30px;
    border-radius: 9px;
    display: grid;
    place-items: center;
    background: #EFF6FF;
    border: 1px solid #BFDBFE;
    color: #1D4ED8;
  }
  .zone-name {
    font-size: 15px;
    font-weight: 700;
    color: #0F172A;
    letter-spacing: -0.01em;
  }
  .zone-tag {
    font-size: 11.5px;
    font-weight: 600;
    padding: 3px 9px;
    border-radius: 999px;
    background: #ECFDF5;
    color: #047857;
    border: 1px solid #A7F3D0;
  }

  .ws-card {
    background: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 14px;
    padding: 13px 14px;
    box-shadow: 0 2px 6px rgba(15, 23, 42, 0.03);
  }
  .ws-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 6px;
  }
  .ws-card-title {
    font-size: 13.5px;
    font-weight: 700;
    color: #0F172A;
    display: flex;
    align-items: center;
    gap: 7px;
  }
  .ws-badge {
    font-size: 11px;
    font-weight: 600;
    color: #475569;
    background: #F1F5F9;
    border: 1px solid #E2E8F0;
    padding: 2px 7px;
    border-radius: 6px;
  }
  .ws-desc {
    font-size: 12px;
    color: #475569;
    line-height: 1.45;
    margin-bottom: 8px;
  }
  .chip-row {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }
  .mono-chip {
    font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, monospace;
    font-size: 11px;
    font-weight: 600;
    padding: 2.5px 6.5px;
    border-radius: 6px;
    background: #F8FAFC;
    border: 1px solid #CBD5E1;
    color: #1E293B;
    white-space: nowrap;
  }
  .mono-chip.blue {
    background: #EFF6FF;
    border-color: #BFDBFE;
    color: #1D4ED8;
  }

  .down-arrows {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 10px;
    color: #64748B;
    font-size: 11.5px;
    font-weight: 600;
    margin: 2px 0;
  }

  .adapter-dock {
    background: linear-gradient(145deg, #0F172A 0%, #1E293B 100%);
    color: #F8FAFC;
    border-radius: 15px;
    padding: 14px 15px;
    border: 1px solid #334155;
    box-shadow: 0 10px 22px -8px rgba(15, 23, 42, 0.35);
  }
  .adapter-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 7px;
  }
  .adapter-name {
    font-family: ui-monospace, SFMono-Regular, "SF Mono", monospace;
    font-size: 13px;
    font-weight: 700;
    color: #93C5FD;
  }
  .adapter-pill {
    font-size: 10.5px;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 999px;
    background: rgba(59, 130, 246, 0.2);
    border: 1px solid rgba(147, 197, 253, 0.35);
    color: #DBEAFE;
    white-space: nowrap;
    flex-shrink: 0;
  }
  .adapter-list {
    list-style: none;
    display: grid;
    gap: 5px;
    font-size: 11.5px;
    color: #CBD5E1;
    line-height: 1.38;
  }
  .adapter-list li {
    display: flex;
    align-items: flex-start;
    gap: 7px;
  }
  .adapter-dot {
    width: 5px;
    height: 5px;
    margin-top: 5px;
    border-radius: 50%;
    background: #38BDF8;
    flex-shrink: 0;
  }

  .no-secret-bar {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 7px 10px;
    border-radius: 10px;
    background: #FEF2F2;
    border: 1px dashed #FECACA;
    color: #B91C1C;
    font-size: 11.5px;
    font-weight: 700;
  }

  /* CENTER HERO: Veilway Gateway Chassis */
  .gateway {
    background: linear-gradient(165deg, #0B1120 0%, #111827 58%, #0F172A 100%);
    border: 2px solid #2563EB;
    box-shadow:
      0 0 0 6px rgba(37, 99, 235, 0.12),
      0 24px 48px -14px rgba(15, 23, 42, 0.42);
    padding: 18px 20px;
    color: #F8FAFC;
    justify-content: space-between;
  }

  .gw-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding-bottom: 12px;
    border-bottom: 1px solid rgba(148, 163, 184, 0.18);
  }
  .gw-brand {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .gw-mark {
    width: 42px;
    height: 42px;
    border-radius: 12px;
    background: linear-gradient(145deg, #1E293B, #090D16);
    border: 1px solid rgba(96, 165, 250, 0.4);
    display: grid;
    place-items: center;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.12), 0 4px 12px rgba(37, 99, 235, 0.25);
  }
  .gw-mark svg {
    width: 28px;
    height: 28px;
  }
  .gw-title {
    font-size: 17px;
    font-weight: 700;
    color: #FFFFFF;
    letter-spacing: -0.015em;
  }
  .gw-sub {
    font-size: 11.5px;
    color: #94A3B8;
    margin-top: 1px;
  }
  .sealed-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 5px 10px;
    border-radius: 999px;
    background: rgba(16, 185, 129, 0.15);
    border: 1px solid rgba(52, 211, 153, 0.4);
    color: #6EE7B7;
    font-size: 11px;
    font-weight: 700;
    white-space: nowrap;
    flex-shrink: 0;
  }

  .pipeline {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .stage-card {
    background: rgba(30, 41, 59, 0.72);
    border: 1px solid rgba(148, 163, 184, 0.22);
    border-radius: 14px;
    padding: 12px 14px;
    position: relative;
  }
  .stage-card.vault {
    background: linear-gradient(135deg, rgba(30, 58, 138, 0.42), rgba(30, 41, 59, 0.78));
    border-color: rgba(96, 165, 250, 0.42);
  }
  .stage-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 5px;
  }
  .stage-name {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13.5px;
    font-weight: 700;
    color: #F8FAFC;
  }
  .step-num {
    width: 20px;
    height: 20px;
    border-radius: 6px;
    background: #2563EB;
    color: #FFFFFF;
    font-size: 11px;
    font-weight: 800;
    display: inline-grid;
    place-items: center;
  }
  .step-num.amber { background: #D97706; }
  .step-num.teal { background: #0D9488; }
  .stage-tag {
    font-family: ui-monospace, SFMono-Regular, monospace;
    font-size: 10.5px;
    font-weight: 600;
    color: #93C5FD;
    background: rgba(15, 23, 42, 0.65);
    border: 1px solid rgba(148, 163, 184, 0.24);
    padding: 2px 8px;
    border-radius: 6px;
    white-space: nowrap;
    flex-shrink: 0;
  }
  .stage-body {
    font-size: 12px;
    color: #CBD5E1;
    line-height: 1.46;
  }
  .stage-pills {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
    margin-top: 7px;
  }
  .dark-chip {
    font-family: ui-monospace, SFMono-Regular, monospace;
    font-size: 10.5px;
    font-weight: 600;
    padding: 2.5px 7px;
    border-radius: 6px;
    background: rgba(15, 23, 42, 0.72);
    border: 1px solid rgba(148, 163, 184, 0.25);
    color: #E2E8F0;
  }
  .dark-chip.accent {
    border-color: rgba(96, 165, 250, 0.45);
    color: #BFDBFE;
    background: rgba(37, 99, 235, 0.18);
  }
  .dark-chip.warn {
    border-color: rgba(251, 191, 36, 0.4);
    color: #FDE68A;
    background: rgba(217, 119, 6, 0.16);
  }
  .dark-chip.emerald {
    border-color: rgba(52, 211, 153, 0.4);
    color: #A7F3D0;
    background: rgba(16, 185, 129, 0.15);
  }

  /* /data persistence dock inside gateway */
  .data-dock {
    background: rgba(9, 13, 22, 0.78);
    border: 1px solid rgba(148, 163, 184, 0.24);
    border-radius: 14px;
    padding: 11px 13px;
  }
  .data-dock-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 11.5px;
    font-weight: 700;
    color: #94A3B8;
    margin-bottom: 8px;
  }
  .data-grid {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 8px;
  }
  .data-tile {
    background: rgba(30, 41, 59, 0.65);
    border: 1px solid rgba(148, 163, 184, 0.18);
    border-radius: 10px;
    padding: 8px 9px;
  }
  .data-tile-title {
    font-size: 11px;
    font-weight: 700;
    color: #F1F5F9;
    margin-bottom: 2px;
    white-space: nowrap;
  }
  .data-tile-sub {
    font-size: 10.5px;
    color: #94A3B8;
    line-height: 1.3;
  }

  /* RIGHT ZONE: Upstreams */
  .upstreams {
    background: rgba(255, 255, 255, 0.88);
    border: 1.5px solid #CBD5E1;
    box-shadow:
      0 14px 32px -12px rgba(15, 23, 42, 0.09),
      inset 0 1px 0 #FFFFFF;
    padding: 18px 16px;
    justify-content: space-between;
  }
  .route-banner {
    font-size: 11px;
    font-weight: 600;
    color: #0F766E;
    background: #F0FDFA;
    border: 1px solid #99F6E4;
    border-radius: 9px;
    padding: 6px 10px;
    text-align: center;
  }
  .proto-stack {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .proto-card {
    height: 82px;
    background: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 13px;
    padding: 11px 13px;
    display: flex;
    align-items: center;
    gap: 12px;
    box-shadow: 0 2px 6px rgba(15, 23, 42, 0.03);
  }
  .proto-icon {
    width: 42px;
    height: 42px;
    border-radius: 11px;
    display: grid;
    place-items: center;
    flex-shrink: 0;
    border: 1px solid rgba(15, 23, 42, 0.08);
  }
  .proto-icon img, .proto-icon svg {
    width: 24px;
    height: 24px;
    object-fit: contain;
  }
  .proto-name {
    font-size: 14px;
    font-weight: 700;
    color: #0F172A;
    margin-bottom: 2px;
  }
  .proto-meta {
    font-size: 11.5px;
    color: #475569;
    line-height: 1.35;
  }

  /* Connectors columns */
  .bridge-col {
    position: relative;
    height: 626px;
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .bridge-svg {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    overflow: visible;
  }
  .bridge-pill {
    position: relative;
    z-index: 4;
    background: #0F172A;
    color: #F8FAFC;
    border: 1.5px solid #3B82F6;
    border-radius: 11px;
    padding: 7px 9px;
    text-align: center;
    box-shadow: 0 8px 18px rgba(37, 99, 235, 0.22);
  }
  .bridge-pill-top {
    font-family: ui-monospace, SFMono-Regular, monospace;
    font-size: 11px;
    font-weight: 800;
    color: #93C5FD;
  }
  .bridge-pill-sub {
    font-size: 10px;
    font-weight: 600;
    color: #E2E8F0;
    margin-top: 2px;
  }

  /* Bottom caption strip */
  .footer {
    position: relative;
    z-index: 3;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 6px;
    font-size: 12px;
    color: #475569;
    font-weight: 500;
  }
  .footer-strong {
    color: #0F172A;
    font-weight: 700;
  }
</style>
</head>
<body>
  <div class="canvas">
    <!-- Top Header -->
    <header class="header">
      <div class="title-group">
        <span class="eyebrow-pill"><span class="eyebrow-dot"></span>Veilway Architecture</span>
        <h1 class="diagram-title">${copy.title}</h1>
        <span class="diagram-sub">${copy.subtitle}</span>
      </div>
      <div class="legend-group">
        <span class="legend-chip"><span class="swatch" style="background:#3B82F6"></span>${copy.legend1}</span>
        <span class="legend-chip"><span class="swatch" style="background:#10B981"></span>${copy.legend2}</span>
        <span class="legend-chip"><span class="swatch" style="background:#F59E0B"></span>${copy.legend3}</span>
      </div>
    </header>

    <!-- 3-Plane Spatial Architecture -->
    <section class="stage">
      <!-- Plane 1: Agent Workstation -->
      <div class="zone-shell workstation">
        <div>
          <div class="zone-head">
            <div class="zone-title-wrap">
              <span class="zone-icon">
                <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>
              </span>
              <span class="zone-name">${copy.wsTitle}</span>
            </div>
            <span class="zone-tag">${copy.wsTag}</span>
          </div>
        </div>

        <div class="ws-card">
          <div class="ws-card-head">
            <span class="ws-card-title">${copy.mcpTitle}</span>
            <span class="ws-badge">MCP Stdio</span>
          </div>
          <p class="ws-desc">${copy.mcpDesc}</p>
          <div class="chip-row">
            <span class="mono-chip blue">applications.list</span>
            <span class="mono-chip blue">veilway_tunnel_open</span>
          </div>
        </div>

        <div class="ws-card">
          <div class="ws-card-head">
            <span class="ws-card-title">${copy.cliTitle}</span>
            <span class="ws-badge">127.0.0.1</span>
          </div>
          <p class="ws-desc">${copy.cliDesc}</p>
          <div class="chip-row">
            <span class="mono-chip">psql</span>
            <span class="mono-chip">mysql</span>
            <span class="mono-chip">redis-cli</span>
            <span class="mono-chip">curl</span>
            <span class="mono-chip">ssh</span>
          </div>
        </div>

        <div class="down-arrows">
          <span>↓ ${copy.loopbackFlow} ↓</span>
        </div>

        <div class="adapter-dock">
          <div class="adapter-top">
            <span class="adapter-name">@veilway/agent</span>
            <span class="adapter-pill">${copy.adapterPill}</span>
          </div>
          <ul class="adapter-list">
            <li><span class="adapter-dot"></span><span>${copy.adapter1}</span></li>
            <li><span class="adapter-dot"></span><span>${copy.adapter2}</span></li>
            <li><span class="adapter-dot"></span><span>${copy.adapter3}</span></li>
          </ul>
        </div>

        <div class="no-secret-bar">
          <span>✕ ${copy.noSecretBar}</span>
        </div>
      </div>

      <!-- Left Bridge: HTTPS / WSS + DPoP -->
      <div class="bridge-col">
        <svg class="bridge-svg" viewBox="0 0 104 626" fill="none">
          <defs>
            <linearGradient id="leftPipe" x1="0" y1="472" x2="104" y2="313" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stop-color="#38BDF8" />
              <stop offset="100%" stop-color="#2563EB" />
            </linearGradient>
          </defs>
          <!-- Glowing encrypted tunnel conduit from @veilway/agent adapter into gateway core -->
          <path d="M 0 472 C 52 472, 48 313, 104 313" stroke="rgba(59, 130, 246, 0.18)" stroke-width="10" stroke-linecap="round" />
          <path d="M 0 472 C 52 472, 48 313, 104 313" stroke="url(#leftPipe)" stroke-width="3.5" stroke-linecap="round" />
          <circle cx="3" cy="472" r="4.5" fill="#38BDF8" />
          <circle cx="101" cy="313" r="5" fill="#3B82F6" />
        </svg>
        <div class="bridge-pill" style="transform: translateY(76px)">
          <div class="bridge-pill-top">HTTPS / WSS</div>
          <div class="bridge-pill-sub">${copy.bridgeSub}</div>
        </div>
      </div>

      <!-- Plane 2: Veilway Secretless Gateway -->
      <div class="zone-shell gateway">
        <div class="gw-header">
          <div class="gw-brand">
            <span class="gw-mark">
              <svg viewBox="0 0 32 32" fill="none">
                <path d="M6.2 8.2H11.4L14.7 18V24.2H11.6L6.2 8.2Z" fill="#FAFAFA" />
                <path d="M25.8 8.2H20.6L17.3 18V24.2H20.4L25.8 8.2Z" fill="#FAFAFA" />
                <path d="M16 7.6L18.15 11.1L16 14.6L13.85 11.1Z" fill="#3B82F6" />
              </svg>
            </span>
            <div>
              <div class="gw-title">${copy.gwTitle}</div>
              <div class="gw-sub">${copy.gwSub}</div>
            </div>
          </div>
          <span class="sealed-pill">🔒 ${copy.sealedBadge}</span>
        </div>

        <div class="pipeline">
          <!-- Stage 1 -->
          <div class="stage-card">
            <div class="stage-top">
              <span class="stage-name"><span class="step-num amber">1</span>${copy.s1Title}</span>
              <span class="stage-tag">Fail-Closed Policy</span>
            </div>
            <p class="stage-body">${copy.s1Body}</p>
            <div class="stage-pills">
              <span class="dark-chip warn">allow_sftp: false</span>
              <span class="dark-chip warn">SSH Forwarding Policy</span>
              <span class="dark-chip warn">HTTP Secret-Echo Block</span>
            </div>
          </div>

          <!-- Stage 2 -->
          <div class="stage-card vault">
            <div class="stage-top">
              <span class="stage-name"><span class="step-num">2</span>${copy.s2Title}</span>
              <span class="stage-tag">Zero Secret Leak</span>
            </div>
            <p class="stage-body">${copy.s2Body}</p>
            <div class="stage-pills">
              <span class="dark-chip accent">Inline &amp; Shared Credentials</span>
              <span class="dark-chip accent">Vault / OpenBao secret://</span>
              <span class="dark-chip accent">5m Ephemeral SSH CA</span>
            </div>
          </div>

          <!-- Stage 3 -->
          <div class="stage-card">
            <div class="stage-top">
              <span class="stage-name"><span class="step-num teal">3</span>${copy.s3Title}</span>
              <span class="stage-tag">Read-Only Tap</span>
            </div>
            <p class="stage-body">${copy.s3Body}</p>
            <div class="stage-pills">
              <span class="dark-chip emerald">SQL / Redis / HTTP / SSH WireObserver</span>
              <span class="dark-chip emerald">${copy.noKeystrokeChip}</span>
            </div>
          </div>
        </div>

        <!-- /data single-volume persistence dock -->
        <div class="data-dock">
          <div class="data-dock-head">
            <span>${copy.dataHeadLeft}</span>
            <span>VEILWAY_MASTER_KEY (Env-Only)</span>
          </div>
          <div class="data-grid">
            <div class="data-tile">
              <div class="data-tile-title">SQLite (WAL)</div>
              <div class="data-tile-sub">${copy.data1}</div>
            </div>
            <div class="data-tile">
              <div class="data-tile-title">AES-256-GCM .vwrec</div>
              <div class="data-tile-sub">${copy.data2}</div>
            </div>
            <div class="data-tile">
              <div class="data-tile-title">SSE LiveFeedHub</div>
              <div class="data-tile-sub">${copy.data3}</div>
            </div>
          </div>
        </div>
      </div>

      <!-- Right Fan-Out Conduits (Machined pin-ports matching GatewayFlowMap.vue!) -->
      <div class="bridge-col">
        <svg class="bridge-svg" viewBox="0 0 108 626" fill="none">
          <defs>
            <linearGradient id="rightPipe" x1="0" y1="313" x2="108" y2="313" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stop-color="#3B82F6" />
              <stop offset="100%" stop-color="#0D9488" />
            </linearGradient>
          </defs>
          <!-- 5 Pin-port curves fanning to the 5 upstream protocol card centers: y = 114, 206, 298, 390, 482 -->
          <path d="M 0 265 C 54 265, 52 114, 108 114" stroke="url(#rightPipe)" stroke-width="2.6" />
          <path d="M 0 285 C 54 285, 52 206, 108 206" stroke="url(#rightPipe)" stroke-width="2.6" />
          <path d="M 0 305 C 54 305, 52 298, 108 298" stroke="url(#rightPipe)" stroke-width="2.6" />
          <path d="M 0 325 C 54 325, 52 390, 108 390" stroke="url(#rightPipe)" stroke-width="2.6" />
          <path d="M 0 345 C 54 345, 52 482, 108 482" stroke="url(#rightPipe)" stroke-width="2.6" />

          <circle cx="2" cy="265" r="4" fill="#60A5FA" />
          <circle cx="2" cy="285" r="4" fill="#60A5FA" />
          <circle cx="2" cy="305" r="4" fill="#60A5FA" />
          <circle cx="2" cy="325" r="4" fill="#60A5FA" />
          <circle cx="2" cy="345" r="4" fill="#60A5FA" />

          <circle cx="105" cy="114" r="4" fill="#3166A6" />
          <circle cx="105" cy="206" r="4" fill="#087C86" />
          <circle cx="105" cy="298" r="4" fill="#C63248" />
          <circle cx="105" cy="390" r="4" fill="#5D64BE" />
          <circle cx="105" cy="482" r="4" fill="#42637F" />
        </svg>
      </div>

      <!-- Plane 3: Upstream Infrastructure -->
      <div class="zone-shell upstreams">
        <div class="zone-head" style="margin-bottom:4px">
          <div class="zone-title-wrap">
            <span class="zone-icon" style="background:#F0FDFA;border-color:#99F6E4;color:#0F766E">
              <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"/></svg>
            </span>
            <span class="zone-name">${copy.upTitle}</span>
          </div>
        </div>

        <div class="proto-stack">
          <div class="proto-card">
            <span class="proto-icon" style="background:rgba(49,102,166,0.1);border-color:rgba(49,102,166,0.22)">
              <img src="${icons.postgres}" alt="PostgreSQL" />
            </span>
            <div>
              <div class="proto-name">PostgreSQL</div>
              <div class="proto-meta">${copy.pgMeta}</div>
            </div>
          </div>

          <div class="proto-card">
            <span class="proto-icon" style="background:rgba(8,124,134,0.1);border-color:rgba(8,124,134,0.22)">
              <img src="${icons.mysql}" alt="MySQL" style="border-radius:4px" />
            </span>
            <div>
              <div class="proto-name">MySQL</div>
              <div class="proto-meta">${copy.myMeta}</div>
            </div>
          </div>

          <div class="proto-card">
            <span class="proto-icon" style="background:rgba(198,50,72,0.1);border-color:rgba(198,50,72,0.22)">
              <img src="${icons.redis}" alt="Redis" />
            </span>
            <div>
              <div class="proto-name">Redis</div>
              <div class="proto-meta">${copy.rdMeta}</div>
            </div>
          </div>

          <div class="proto-card">
            <span class="proto-icon" style="background:rgba(93,100,190,0.12);border-color:rgba(93,100,190,0.24);color:#5D64BE">
              <svg viewBox="0 0 24 24" fill="none">
                <circle cx="12" cy="12" r="9.5" fill="currentColor" />
                <path d="M3.5 12h17M12 3.1c2.4 2.3 3.6 5.3 3.6 8.9s-1.2 6.6-3.6 8.9c-2.4-2.3-3.6-5.3-3.6-8.9s1.2-6.6 3.6-8.9Z" stroke="#FFFFFF" stroke-width="1.4" />
              </svg>
            </span>
            <div>
              <div class="proto-name">${copy.httpName}</div>
              <div class="proto-meta">${copy.httpMeta}</div>
            </div>
          </div>

          <div class="proto-card">
            <span class="proto-icon" style="background:rgba(66,99,127,0.12);border-color:rgba(66,99,127,0.24);color:#42637F">
              <svg viewBox="0 0 24 24" fill="none">
                <rect x="2.5" y="4.5" width="19" height="15" rx="4" fill="currentColor" />
                <path d="m7 9 3 3-3 3m6 0h4" stroke="#FFFFFF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
              </svg>
            </span>
            <div>
              <div class="proto-name">${copy.sshName}</div>
              <div class="proto-meta">${copy.sshMeta}</div>
            </div>
          </div>
        </div>

        <div class="route-banner">
          ${copy.routeBanner}
        </div>
      </div>
    </section>

    <!-- Footer Strip -->
    <footer class="footer">
      <span><span class="footer-strong">${copy.footLeftBold}</span> · ${copy.footLeft}</span>
      <span><span class="footer-strong">${copy.footRightBold}</span> · ${copy.footRight}</span>
    </footer>
  </div>
</body>
</html>`
}

const COPY_ZH = {
  lang: 'zh-CN',
  filename: 'architecture-zh.png',
  title: '零凭据原生协议访问与旁路审计架构',
  subtitle: 'Agents get access. Secrets stay behind.',
  legend1: 'DPoP 逐请求鉴权隧道',
  legend2: '网关内存代填凭据',
  legend3: '通道护栏与只读旁路审计',
  wsTitle: 'Agent 工作站',
  wsTag: '零明文凭据区',
  mcpTitle: 'Coding Agent (MCP 客户端)',
  mcpDesc: 'Claude Code、Codex、Cursor 等仅通过 MCP 发现获准应用并开关本地隧道，不接触远程执行包装器。',
  cliTitle: '未经修改的原生客户端与驱动',
  cliDesc: '直接连接本机 127.0.0.1 临时回环端口，保留 100% 原生协议语义与交互体验。',
  loopbackFlow: '本机 0600 临时鉴权配置接入',
  adapterPill: '网关自托管 SHA-256 下发',
  adapter1: '本机非导出 P-256 设备身份（浏览器一次批准）',
  adapter2: '5 分钟短期 RS256 JWT + 逐请求 ES256 DPoP 证明',
  adapter3: 'veilway tty 拉起可见本地终端完成人工 sudo 接力',
  noSecretBar: '本机不落盘上游密码、SSH 私钥、API Token 或 Vault 凭据',
  bridgeSub: 'ES256 DPoP 防重放',
  gwTitle: 'Veilway 安全网关',
  gwSub: '单容器只读根文件系统 (UID 10001) · 个人作用域 & 团队共享空间',
  sealedBadge: '凭据全程封存网关内',
  s1Title: '实时授权复核与通道边界护栏',
  s1Body: '撤权 1 秒内切断活跃隧道；默认关闭 SSH SFTP 并拒绝未知子系统；拦截方法/路径越界与上游凭据回显。',
  s2Title: '上游凭据代填与动态 Vault SSH CA',
  s2Body: '网关在协议握手层代填内联/可复用加密凭证，或实时向 HashiCorp Vault / OpenBao 申请 5 分钟一次性 SSH 证书。',
  s3Title: '只读旁路协议观察器与终端录制',
  s3Body: '绝不篡改原生协议字节流；定长旁路提取脱敏操作时间线，并录制仅含下行输出的加密 SSH 终端回放。',
  noKeystrokeChip: '绝不采集客户端上行击键 / sudo 密码',
  dataHeadLeft: '单 /data 持久卷 · 零外部数据库依赖',
  data1: '内建控制面与审计元数据',
  data2: '独立子密钥加密活动与录像',
  data3: 'ok / blocked / error 实时流',
  upTitle: '上游基础设施',
  pgMeta: 'SCRAM / TLS 网关代认证 · SQL 旁路提取',
  myMeta: '原生握手与预编译语句 · 零凭据暴露',
  rdMeta: 'RESP2 / RESP3 协议直连 · 自动脱敏',
  httpName: 'HTTP / 内部与 SaaS API',
  httpMeta: 'Header / Bearer 代注入 · 回显熔断',
  sshName: 'SSH 服务器与集群',
  sshMeta: '主机指纹固定 · 复用通道与 SFTP 门禁',
  routeBanner: '路由支持：直连 · 多跳 SSH 跳板链 · HTTP / SOCKS5 代理',
  footLeftBold: '极简自托管交付',
  footLeft: '单一加固容器 + /data 卷即可运行，无需额外部署 Postgres / Redis / ES',
  footRightBold: '即时撤权生效',
  footRight: '移除空间共享、成员或撤销设备立即终止在途会话',
}

const COPY_EN = {
  lang: 'en',
  filename: 'architecture-en.png',
  title: 'Secretless Native Access & Passive Audit',
  subtitle: 'Agents get access. Secrets stay behind.',
  legend1: 'DPoP Tunnel',
  legend2: 'Gateway Secret Injection',
  legend3: 'Guardrails & Passive Tap',
  wsTitle: 'Agent Workstation',
  wsTag: 'Zero-Secret Zone',
  mcpTitle: 'Coding Agent (MCP Host)',
  mcpDesc: 'Claude Code, Codex, and Cursor use MCP strictly for catalog discovery and local tunnel lifecycle.',
  cliTitle: 'Unmodified Native Clients & SDKs',
  cliDesc: 'Connect to ephemeral 127.0.0.1 loopback ports with 100% native wire-protocol compatibility.',
  loopbackFlow: 'Ephemeral 0600 loopback verifier',
  adapterPill: 'Self-Hosted SHA-256 Bundle',
  adapter1: 'Local P-256 Installation keypair (one-time browser pairing)',
  adapter2: '5-minute RS256 JWT + per-request ES256 DPoP possession proof',
  adapter3: 'veilway tty visible local terminal handoff for human sudo',
  noSecretBar: 'Zero upstream passwords, SSH keys, or API tokens on disk',
  bridgeSub: 'ES256 DPoP Bound',
  gwTitle: 'Veilway Gateway',
  gwSub: 'Single Read-Only Container (UID 10001) · Personal Scope & Shared Spaces',
  sealedBadge: 'Secrets Sealed Inside',
  s1Title: 'Live Authorization & Channel Guardrails',
  s1Body: 'Sub-second tunnel cutoff on revocation; default-off SSH SFTP & fail-closed subsystems; HTTP path/method & secret-echo blocks.',
  s2Title: 'Secret Injection & Vault SSH CA',
  s2Body: 'Injects encrypted inline/reusable credentials at handshake or mints zero-private-key 5-minute SSH certificates via Vault / OpenBao.',
  s3Title: 'Passive WireObservers & Output-Only Recording',
  s3Body: 'Never mutates protocol byte streams; extracts redacted timelines and records downlink-only SSH terminal playback.',
  noKeystrokeChip: 'Never records upstream keystrokes / sudo',
  dataHeadLeft: 'Single /data Volume · Zero External DBs',
  data1: 'Embedded control-plane store',
  data2: 'Keyring-encrypted timelines & casts',
  data3: 'Real-time ok / blocked / error SSE',
  upTitle: 'Upstream Targets',
  pgMeta: 'SCRAM / TLS auth injection · SQL observer',
  myMeta: 'Native handshake & prepared statements',
  rdMeta: 'RESP2 / RESP3 passthrough · arg redaction',
  httpName: 'HTTP / Internal & SaaS APIs',
  httpMeta: 'Bearer / header injection · echo circuit-breaker',
  sshName: 'SSH Servers & Bastions',
  sshMeta: 'Pinned host trust · mux & SFTP guardrails',
  routeBanner: 'Routing: Direct · Multi-Hop SSH Jump Chains · HTTP / SOCKS5 Proxy',
  footLeftBold: '30-Second Self-Hosting',
  footLeft: 'One hardened container + /data volume—no external Postgres, Redis, or Elasticsearch',
  footRightBold: 'Instant Revocation',
  footRight: 'Revoking a share, member, or device severs active tunnels within 1s',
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
