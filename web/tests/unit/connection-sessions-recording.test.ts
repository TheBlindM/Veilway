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
                '\u001b(B\u001b[mLast login: Tue Dec 15 20:50:54 2026 from 114.103.250.201\r\n' +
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
  expect(pre.textContent).toContain('Last login: Tue Dec 15 20:50:54 2026 from 114.103.250.201')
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
