import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { mount, flushPromises } from '@vue/test-utils'

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute('open', '')
  }
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute('open')
  }
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.resetModules()
  sessionStorage.clear()
})

it('renders first-class connection sessions, activity timelines, and SSH terminal playback', async () => {
  const sessionId = '11111111-1111-4111-8111-111111111111'
  const recordingId = '22222222-2222-4222-8222-222222222222'
  const summaryRecord = {
    protocol: 'ssh',
    device_id: 'dev-1',
    started_at: '2026-12-15T07:00:00Z',
    established_at: '2026-12-15T07:00:01Z',
    ended_at: '2026-12-15T07:01:00Z',
    close_reason: 'closed',
    duration_ms: 59000,
    bytes_in: 512,
    bytes_out: 4096,
    status: 'closed',
    activity_count: 2,
    dropped_events: 0,
    observer_degraded: false,
    has_recording: true,
    recording_bytes: 2048,
    context: {
      user_id: 'u-1',
      user_name: 'Alice',
      device_name: 'MacBook Pro',
      runtime_session_id: null,
      client_type: 'claude-code',
      application_id: 'app-ssh-1',
      application_name: 'Prod Bastion',
      application_type: 'ssh-tunnel',
      operation: 'ssh.connect',
      connection: {
        id: sessionId,
        config_version: 2,
        resource_owner_user_id: 'u-1',
        source: { kind: 'personal', workspace_id: 'ws-1' },
      },
    },
  }
  const detailRecord = {
    ...summaryRecord,
    recordings: [
      {
        id: recordingId,
        session_id: sessionId,
        kind: 'terminal',
        channel_label: 'shell#1',
        format: 'terminal_v1',
        size_bytes: 1024,
        item_count: 3,
        duration_ms: 4000,
        started_at: '2026-12-15T07:00:01Z',
        ended_at: '2026-12-15T07:00:05Z',
        expires_at: 1900000000,
      },
    ],
  }

  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      let body: unknown = null
      if (path.includes('/connection-sessions?')) {
        body = [summaryRecord]
      } else if (path.endsWith(`/connection-sessions/${sessionId}`)) {
        body = detailRecord
      } else if (path.includes(`/connection-sessions/${sessionId}/activities`)) {
        body = {
          session_id: sessionId,
          total: 2,
          offset: 0,
          limit: 200,
          expires_at: 1900000000,
          events: [
            {
              seq: 1,
              occurred_at_ms: 1797318002000,
              protocol: 'ssh',
              kind: 'ssh_exec',
              channel_id: 1,
              command: 'uname -a',
              truncated: false,
              pty: false,
              exit_status: 0,
              bytes_out: 128,
              latency_ms: 35,
            },
            {
              seq: 2,
              occurred_at_ms: 1797318005000,
              protocol: 'ssh',
              kind: 'ssh_shell',
              channel_id: 2,
              recording_id: recordingId,
              term: 'xterm-256color',
              cols: 120,
              rows: 40,
              exit_status: 0,
              duration_ms: 4000,
            },
          ],
        }
      } else if (path.endsWith(`/recordings/${recordingId}`)) {
        body = {
          recording: detailRecord.recordings[0],
          frames: [
            { type: 'header', cols: 120, rows: 40, term: 'xterm-256color', timestamp: 1797318001 },
            {
              type: 'output',
              t: 0.2,
              stream: 1,
              data: '\u001b[32mhello@prod\u001b[0m:~$ ls\r\napp.log\r\n',
            },
            { type: 'resize', t: 1.0, cols: 140, rows: 44 },
          ],
        }
      }
      if (body === null) throw new Error(`Unexpected fetch: ${path}`)
      return new Response(JSON.stringify(body), { status: 200 })
    }),
  )

  const Component = (await import('../../src/features/usage/ConnectionSessions.vue')).default
  const wrapper = mount(Component, {
    props: { scope: 'personal' },
    attachTo: document.body,
  })
  await flushPromises()

  expect(wrapper.text()).toContain('Prod Bastion')
  expect(wrapper.text()).toContain('SSH')
  expect(wrapper.text()).toContain('2 activities')
  expect(wrapper.text()).toContain('Recorded')

  const rowButton = wrapper.findAll('button').find((btn) => btn.text().includes('Prod Bastion'))
  expect(rowButton).toBeDefined()
  await rowButton!.trigger('click')
  await flushPromises()

  const drawer = document.querySelector('dialog[open]')
  expect(drawer).not.toBeNull()
  expect(drawer!.textContent).toContain('uname -a')
  expect(drawer!.textContent).toContain('Interactive shell (xterm-256color, 120×40)')

  const replayBtn = Array.from(drawer!.querySelectorAll('button')).find((btn) =>
    btn.textContent?.includes('Replay terminal'),
  )
  expect(replayBtn).toBeDefined()
  replayBtn!.click()
  await flushPromises()

  expect(drawer!.textContent).toContain('hello@prod:~$ ls')
  expect(drawer!.textContent).toContain('app.log')
  expect(drawer!.textContent).toContain('140×44')
  expect(drawer!.textContent).toContain('Download .cast')
  expect(drawer!.textContent).toContain('Output-only recording.')

  wrapper.unmount()
})

it('formats long durations, reconciles recording bytes, and strips internal ssh-tty markers in replay', async () => {
  const sessionId = '33333333-3333-4333-8333-333333333333'
  const recordingId = '44444444-4444-4444-8444-444444444444'
  const record = {
    protocol: 'ssh',
    device_id: 'dev-1',
    started_at: '2026-12-15T12:50:54Z',
    established_at: '2026-12-15T12:50:55Z',
    ended_at: '2026-12-15T12:54:28Z',
    close_reason: 'client_closed',
    duration_ms: 214218,
    bytes_in: 3993,
    bytes_out: 3072,
    status: 'closed',
    activity_count: 0,
    dropped_events: 0,
    observer_degraded: false,
    has_recording: true,
    recording_bytes: 0,
    recordings: [
      {
        id: recordingId,
        session_id: sessionId,
        kind: 'terminal',
        channel_label: 'shell#1',
        format: 'terminal_v1',
        size_bytes: 4096,
        item_count: 6,
        duration_ms: 213000,
        started_at: '2026-12-15T12:50:55Z',
        ended_at: '2026-12-15T12:54:28Z',
        expires_at: 1900000000,
      },
    ],
    context: {
      user_id: 'u-1',
      user_name: 'Alice',
      device_name: 'MacBook Pro',
      runtime_session_id: null,
      client_type: 'claude-code',
      application_id: 'app-ssh-2',
      application_name: 'Debian Host',
      application_type: 'ssh-tunnel',
      operation: 'ssh.connect',
      connection: {
        id: sessionId,
        config_version: 1,
        resource_owner_user_id: 'u-1',
        source: { kind: 'personal', workspace_id: 'ws-1' },
      },
    },
  }

  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      let body: unknown = null
      if (path.includes('/connection-sessions?')) {
        body = [record]
      } else if (path.endsWith(`/connection-sessions/${sessionId}`)) {
        body = record
      } else if (path.includes(`/connection-sessions/${sessionId}/activities`)) {
        body = {
          session_id: sessionId,
          total: 0,
          offset: 0,
          limit: 200,
          expires_at: null,
          events: [],
        }
      } else if (path.endsWith(`/recordings/${recordingId}`)) {
        body = {
          recording: record.recordings[0],
          frames: [
            { type: 'header', cols: 80, rows: 24, term: 'xterm-256color', timestamp: 1797318001 },
            {
              type: 'output',
              t: 0.1,
              stream: 1,
              data:
                '\u001b(B\u001b[mLast login: Tue Dec 15 20:50:54 2026 from 203.0.113.10\r\n' +
                'user@debian:~$ stty -echo\r<FRONTEND=noninteractive TERM=xterm-256color /bin/sh\r\n' +
                '\r\n__VW_BOOT_31dce91233fac4d6__\r\n' +
                'sudo: a password is required\r\n\r\n__VW_PRB_6484b312f178970f:1__\r\n' +
                '[sudo] password for user: \r\n\r\n__VW_UNL_1122334455667788:0__\r\n' +
                'uid=0(root) gid=0(root)\r\n\r\n__VW_END_8877665544332211:0__\r\n',
            },
          ],
        }
      }
      if (body === null) throw new Error(`Unexpected fetch: ${path}`)
      return new Response(JSON.stringify(body), { status: 200 })
    }),
  )

  const Component = (await import('../../src/features/usage/ConnectionSessions.vue')).default
  const wrapper = mount(Component, {
    props: { scope: 'personal' },
    attachTo: document.body,
  })
  await flushPromises()

  expect(wrapper.text()).toContain('3m 34s')
  expect(wrapper.text()).not.toContain('214218 ms')

  const rowButton = wrapper.findAll('button').find((btn) => btn.text().includes('Debian Host'))
  await rowButton!.trigger('click')
  await flushPromises()

  const drawer = document.querySelector('dialog[open]')!
  expect(drawer.textContent).toContain('3m 34s')
  expect(drawer.textContent).toContain('4.0 KB')

  const pre = drawer.querySelector('pre')!
  expect(pre.textContent).toContain('Last login: Tue Dec 15 20:50:54 2026 from 203.0.113.10')
  expect(pre.textContent).toContain('[sudo] password for user:')
  expect(pre.textContent).toContain('uid=0(root) gid=0(root)')
  expect(pre.textContent).not.toContain('__VW_BOOT_')
  expect(pre.textContent).not.toContain('__VW_PRB_')
  expect(pre.textContent).not.toContain('__VW_UNL_')
  expect(pre.textContent).not.toContain('__VW_END_')
  expect(pre.textContent).not.toContain('FRONTEND=noninteractive')
  expect(pre.textContent).not.toContain('sudo: a password is required')
  expect(pre.textContent?.startsWith('B')).toBe(false)

  // Auto-scrolls to follow output when scrubbing or playing, and exposes "Follow output" when scrolled up
  Object.defineProperty(pre, 'scrollHeight', { configurable: true, value: 960 })
  Object.defineProperty(pre, 'clientHeight', { configurable: true, value: 320 })
  const scrubber = drawer.querySelector('input[type="range"]') as HTMLInputElement
  scrubber.value = '0.05'
  scrubber.dispatchEvent(new Event('input'))
  await flushPromises()
  scrubber.value = '0.1'
  scrubber.dispatchEvent(new Event('input'))
  await flushPromises()
  expect(pre.scrollTop).toBe(960)

  pre.dispatchEvent(new WheelEvent('wheel', { deltaY: -40 }))
  await flushPromises()
  const followBtn = Array.from(drawer.querySelectorAll('button')).find((btn) =>
    btn.textContent?.includes('Follow output'),
  )
  expect(followBtn).toBeDefined()
  pre.scrollTop = 100
  followBtn!.click()
  await flushPromises()
  expect(pre.scrollTop).toBe(960)

  wrapper.unmount()
})

it('omits the redundant Source filter, merges All scopes sessions routed to their owning workspace, and lets Recording policy switch scopes with owner checks', async () => {
  const personalSessionId = '55555555-5555-4555-8555-555555555555'
  const corpSessionId = '66666666-6666-4666-8666-666666666666'
  const corpRecordingId = '77777777-7777-4777-8777-777777777777'
  const corpSlug = '019b2f4a-1111-7000-8000-000000001111'

  const personalRecord = {
    protocol: 'mysql',
    device_id: 'dev-1',
    started_at: '2026-12-16T08:00:00Z',
    established_at: '2026-12-16T08:00:01Z',
    ended_at: '2026-12-16T08:00:10Z',
    close_reason: 'client_closed',
    duration_ms: 9000,
    bytes_in: 128,
    bytes_out: 512,
    status: 'closed',
    activity_count: 1,
    dropped_events: 0,
    observer_degraded: false,
    has_recording: false,
    recording_bytes: 0,
    context: {
      user_id: 'u-1',
      user_name: 'Alice',
      device_name: 'MacBook Pro',
      runtime_session_id: null,
      client_type: 'codex',
      application_id: 'app-mysql-1',
      application_name: 'Personal MySQL',
      application_type: 'mysql-tunnel',
      operation: 'mysql.connect',
      connection: {
        id: personalSessionId,
        config_version: 1,
        resource_owner_user_id: 'u-1',
        source: { kind: 'personal', workspace_id: 'w-personal' },
      },
    },
  }

  const corpRecord = {
    protocol: 'ssh',
    device_id: 'dev-2',
    started_at: '2026-12-16T08:05:00Z',
    established_at: '2026-12-16T08:05:01Z',
    ended_at: '2026-12-16T08:05:04Z',
    close_reason: 'client_closed',
    duration_ms: 3000,
    bytes_in: 256,
    bytes_out: 1024,
    status: 'closed',
    activity_count: 0,
    dropped_events: 0,
    observer_degraded: false,
    has_recording: true,
    recording_bytes: 512,
    recordings: [
      {
        id: corpRecordingId,
        session_id: corpSessionId,
        kind: 'terminal',
        channel_label: 'shell#1',
        format: 'terminal_v1',
        size_bytes: 512,
        item_count: 2,
        duration_ms: 3000,
        started_at: '2026-12-16T08:05:01Z',
        ended_at: '2026-12-16T08:05:04Z',
        expires_at: 1900000000,
      },
    ],
    context: {
      user_id: 'u-2',
      user_name: 'Bob',
      device_name: 'Team Linux',
      runtime_session_id: null,
      client_type: 'claude-code',
      application_id: 'app-ssh-corp',
      application_name: 'Corp Bastion',
      application_type: 'ssh-tunnel',
      operation: 'ssh.connect',
      connection: {
        id: corpSessionId,
        config_version: 1,
        resource_owner_user_id: 'u-1',
        source: {
          kind: 'shared',
          share_id: 'sh-1',
          workspace_id: corpSlug,
          workspace_slug: corpSlug,
          workspace_name: '公司',
        },
      },
    },
  }

  const savedPolicySlugs: string[] = []
  const requestedPaths: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string, init?: RequestInit) => {
      requestedPaths.push(`${init?.method ?? 'GET'} ${path}`)
      if (path.endsWith('/config')) {
        return new Response(
          JSON.stringify({ mode: 'local', login_url: null, needs_setup: false }),
          { status: 200 },
        )
      }
      if (path.endsWith('/session')) {
        return new Response(
          JSON.stringify({
            mode: 'local',
            authenticated: true,
            csrf_token: 'csrf-test',
            expires_at: '2099-01-01T00:00:00Z',
            user: {
              issuer: 'veilway:local',
              subject: 'u-1',
              id: 'u-1',
              display_name: 'Alice',
              role: 'user',
            },
          }),
          { status: 200 },
        )
      }
      if (path === '/api/v1/workspaces') {
        return new Response(
          JSON.stringify([
            { id: 'w-personal', slug: 'ws-u1', display_name: 'Personal', role: 'owner' },
            { id: corpSlug, slug: corpSlug, display_name: '公司', role: 'member' },
          ]),
          { status: 200 },
        )
      }
      if (path.startsWith('/api/v1/workspaces/ws-u1/connection-sessions?')) {
        return new Response(JSON.stringify([personalRecord]), { status: 200 })
      }
      if (path.startsWith(`/api/v1/workspaces/${corpSlug}/connection-sessions?`)) {
        return new Response(JSON.stringify([corpRecord]), { status: 200 })
      }
      if (path === `/api/v1/workspaces/${corpSlug}/connection-sessions/${corpSessionId}`) {
        return new Response(JSON.stringify(corpRecord), { status: 200 })
      }
      if (
        path.startsWith(
          `/api/v1/workspaces/${corpSlug}/connection-sessions/${corpSessionId}/activities`,
        )
      ) {
        return new Response(
          JSON.stringify({
            session_id: corpSessionId,
            total: 0,
            offset: 0,
            limit: 200,
            expires_at: 1900000000,
            events: [],
          }),
          { status: 200 },
        )
      }
      if (
        path ===
        `/api/v1/workspaces/${corpSlug}/connection-sessions/${corpSessionId}/recordings/${corpRecordingId}`
      ) {
        return new Response(
          JSON.stringify({
            recording: corpRecord.recordings[0],
            frames: [
              {
                type: 'header',
                cols: 80,
                rows: 24,
                term: 'xterm-256color',
                timestamp: 1797408301,
              },
              { type: 'output', t: 0.1, stream: 1, data: 'bob@corp:~$ whoami\r\nbob\r\n' },
            ],
          }),
          { status: 200 },
        )
      }
      if (path === '/api/v1/workspaces/ws-u1/execution-log-policy') {
        if (init?.method === 'PUT') {
          expect(JSON.parse(String(init.body))).toMatchObject({
            record_protocol_content: true,
            recording_quota_mib: 128,
          })
          savedPolicySlugs.push('ws-u1')
        }
        return new Response(
          JSON.stringify({
            enabled: true,
            retention_days: 7,
            max_body_bytes: 16384,
            minimum_role: 'owner',
            record_protocol_activity: true,
            record_terminal_output: true,
            backpressure_mode: 'best_effort',
            max_summary_bytes: 4096,
          }),
          { status: 200 },
        )
      }
      if (path === `/api/v1/workspaces/${corpSlug}/execution-log-policy`) {
        return new Response(
          JSON.stringify({
            enabled: true,
            retention_days: 30,
            max_body_bytes: 16384,
            minimum_role: 'member',
            record_protocol_activity: true,
            record_terminal_output: false,
            backpressure_mode: 'strict',
            max_summary_bytes: 4096,
          }),
          { status: 200 },
        )
      }
      throw new Error(`Unexpected fetch: ${init?.method ?? 'GET'} ${path}`)
    }),
  )

  const authSession = await import('../../src/lib/auth-session')
  await authSession.discoverAuthentication()
  const workspace = await import('../../src/app/workspace')
  await workspace.refreshWorkspaces()
  const Component = (await import('../../src/features/usage/ConnectionSessions.vue')).default
  const wrapper = mount(Component, {
    props: { scope: 'all' },
    attachTo: document.body,
  })
  await flushPromises()

  // 1. Redundant inner "Source" filter is gone
  expect(wrapper.text()).not.toContain('All sources')
  const filterLabels = wrapper.findAll('.log-filters label, .log-filters span')
  expect(filterLabels.some((el) => el.text() === 'Source')).toBe(false)

  // 2. Merged newest-first across scopes with scope attribution
  const sessionButtons = wrapper
    .findAll('button')
    .filter((btn) => btn.text().includes('Corp Bastion') || btn.text().includes('Personal MySQL'))
  expect(sessionButtons).toHaveLength(2)
  expect(sessionButtons[0].text()).toContain('Corp Bastion')
  expect(sessionButtons[0].text()).toContain('公司')
  expect(sessionButtons[1].text()).toContain('Personal MySQL')
  expect(sessionButtons[1].text()).toContain('Personal')

  // 3. Clicking a shared-space session under All scopes routes detail & replay to corpSlug
  await sessionButtons[0].trigger('click')
  await flushPromises()
  const detailDrawer = document.querySelector('dialog[open]')!
  expect(detailDrawer.textContent).toContain('bob@corp:~$ whoami')
  const castLink = detailDrawer.querySelector('a[download]')
  expect(castLink?.getAttribute('href')).toContain(`/api/v1/workspaces/${corpSlug}/`)

  // Close session drawer
  const closeDrawerBtn = Array.from(detailDrawer.querySelectorAll('button')).find(
    (btn) => btn.textContent?.trim() === 'Close',
  )!
  closeDrawerBtn.click()
  await flushPromises()

  // 4. Recording policy modal under All scopes defaults to Personal (editable) and makes non-owner shared space read-only
  const policyBtn = wrapper
    .findAll('button')
    .find((btn) => btn.text().includes('Recording policy'))!
  await policyBtn.trigger('click')
  await flushPromises()

  const policyDialog = document.querySelector('dialog[open]')!
  expect(policyDialog.textContent).toContain('Policy scope')
  const saveBtn = Array.from(policyDialog.querySelectorAll('button')).find((btn) =>
    btn.textContent?.includes('Save policy'),
  )!
  expect(saveBtn.disabled).toBe(false)
  const content = policyDialog.querySelectorAll<HTMLButtonElement>('[role=switch]')[2]
  expect(content.getAttribute('aria-checked')).toBe('false')
  content.click()
  const quota = policyDialog.querySelector<HTMLInputElement>('input[max="1048576"]')!
  quota.value = '0'
  quota.dispatchEvent(new Event('input', { bubbles: true }))
  await flushPromises()
  expect(saveBtn.disabled).toBe(true)
  quota.value = '128'
  quota.dispatchEvent(new Event('input', { bubbles: true }))
  await flushPromises()
  expect(saveBtn.disabled).toBe(false)
  saveBtn.click()
  await flushPromises()
  expect(savedPolicySlugs).toEqual(['ws-u1'])

  // Switch Policy scope inside modal to 公司 (member, not owner) -> read-only notice & save disabled
  const scopeSelectBtn = Array.from(policyDialog.querySelectorAll('button')).find(
    (btn) =>
      btn.getAttribute('aria-haspopup') === 'listbox' && btn.textContent?.includes('Personal'),
  )!
  scopeSelectBtn.click()
  await flushPromises()
  const corpOption = Array.from(policyDialog.querySelectorAll('[role="option"]')).find((opt) =>
    opt.textContent?.includes('公司'),
  )!
  ;(corpOption as HTMLElement).click()
  await flushPromises()

  expect(policyDialog.textContent).toContain(
    'Only the shared space owner can change this recording policy.',
  )
  const saveBtnAfter = Array.from(policyDialog.querySelectorAll('button')).find((btn) =>
    btn.textContent?.includes('Save policy'),
  )!
  expect(saveBtnAfter.disabled).toBe(true)

  wrapper.unmount()
  workspace.clearWorkspaces()
})

it('pages through guarded activity with matching audit IDs, decisions and results', async () => {
  const sessionId = '11111111-1111-4111-8111-111111111111'
  const operationId = '33333333-3333-4333-8333-333333333333'
  const result = 'C\x00\x00\x00\x0dSELECT 1\x00Z\x00\x00\x00\x05I'
  const detail = {
    protocol: 'postgres',
    device_id: 'device-test',
    started_at: '2026-12-26T07:00:00Z',
    ended_at: '2026-12-26T07:00:02Z',
    close_reason: 'closed',
    duration_ms: 2000,
    bytes_in: 4096,
    bytes_out: 4096,
    status: 'closed',
    activity_count: 201,
    has_recording: true,
    recording_bytes: 16000,
    context: { application_name: 'Recorded DB', connection: { id: sessionId } },
  }
  const base = { protocol: 'postgres', occurred_at_ms: 1797318002000, truncated: false }
  const audit = {
    operation_id: operationId,
    operation: 'query',
    rows: 1,
    bytes: 136,
    latency_ms: 9,
    outcome: 'success',
  }
  vi.stubGlobal(
    'fetch',
    vi.fn(async (path: string) => {
      if (path.endsWith('/connection-sessions/' + sessionId)) return Response.json(detail)
      if (path.endsWith('/connection-sessions/' + sessionId + '/content/replay-1?cursor=48')) {
        return Response.json({
          chunks: [
            { id: 'replay-1', index: 0, stream: 'postgres', elapsed_ms: 3, data: btoa(result) },
          ],
          next: null,
        })
      }
      const offset = Number(new URL(path, 'http://localhost').searchParams.get('offset') ?? 0)
      const events =
        offset === 200
          ? [
              {
                ...base,
                seq: 201,
                kind: 'postgres_query',
                sql: 'DELETE FROM orders',
                status: 'denied',
                audit: {
                  ...audit,
                  operation_id: 'last-action',
                  outcome: 'not_sent',
                  denial: 'WRITE_DENIED',
                  rows: 0,
                  bytes: 0,
                },
              },
            ]
          : [
              {
                ...base,
                seq: 1,
                kind: 'postgres_query',
                sql: 'SELECT id FROM orders',
                status: 'ok',
                content: { id: 'replay-1', bytes: result.length, cursor: 48, chunks: 1 },
                audit,
              },
              {
                ...base,
                seq: 2,
                kind: 'protocol_operation',
                operation: 'bind',
                summary: 'Bind order lookup',
              },
            ]
      return Response.json({ session_id: sessionId, total: 201, offset, limit: 200, events })
    }),
  )
  const Modal = (await import('../../src/features/usage/ConnectionSessionDetailModal.vue')).default
  const wrapper = mount(Modal, {
    props: { open: true, scope: 'personal', sessionId },
    attachTo: document.body,
  })
  await flushPromises()
  const drawer = document.querySelector('dialog[open]')!
  expect(drawer.textContent).toContain('SELECT id FROM orders')
  expect(drawer.textContent).toContain('Succeeded')
  expect(drawer.textContent).toContain(operationId)
  expect(drawer.textContent).toContain('Bind order lookup')
  const button = (name: string) =>
    Array.from(drawer.querySelectorAll('button')).find((el) => el.textContent?.trim() === name)!
  expect(drawer.textContent).not.toContain('ReadyForQuery')
  button('View full content').click()
  await flushPromises()
  expect(drawer.textContent).toContain('ReadyForQuery I')
  expect(drawer.textContent).toContain('Database response')
  button('Next page').click()
  await flushPromises()
  expect(drawer.textContent).toContain('DELETE FROM orders')
  expect(drawer.textContent).toContain('WRITE_DENIED')
  expect(drawer.textContent).toContain('Not sent upstream')
  expect(drawer.textContent).not.toContain(operationId)
  expect(drawer.textContent).not.toContain('ReadyForQuery I')
  button('Previous page').click()
  await flushPromises()
  expect(drawer.textContent).toContain(operationId)
  wrapper.unmount()
})
