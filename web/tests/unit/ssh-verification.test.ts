import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'
import SshVerificationPage from '../../src/features/ssh/SshVerificationPage.vue'
import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { api, establishLocalSession, clearSession, type SshChallenge } from '../../src/lib/api'
import { sshConfig, sshDraft } from '../../src/features/ssh/profile'
import SshChallengePanel from '../../src/features/ssh/SshChallengePanel.vue'
import { useSshCheck } from '../../src/features/ssh/useSshCheck'

enableAutoUnmount(afterEach)
beforeEach(() => {
  establishLocalSession('browser-only')
})
afterEach(() => {
  clearSession()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  vi.useRealTimers()
})
const challenge: SshChallenge = {
  id: 'verification',
  purpose: 'connection',
  connection_id: 'verification',
  application_id: 'a',
  application_name: 'Web01',
  host: 'jump.example.test',
  port: 2222,
  user: 'dev',
  host_key_sha256: 'SHA256:pin',
  status: 'waiting',
  round: 1,
  expires_at: Math.floor(Date.now() / 1000) + 120,
  name: '<img src=x>',
  instructions: 'Choose\u202emethod',
  prompts: [
    { text: 'Method', echo: true },
    { text: '', echo: false },
    { text: 'Response', echo: false },
  ],
}
const json = (body: unknown) => new Response(JSON.stringify(body))
it('keeps server text inert, protects all inputs and sends a single ordered answer per round', async () => {
  const posts: RequestInit[] = []
  vi.stubGlobal('fetch', async (path: string, init: RequestInit) => {
    if (path.endsWith('/answer')) {
      posts.push(init)
      return new Response(null, { status: 204 })
    }
    return json(
      posts.length ? { ...challenge, round: 2, prompts: [{ text: 'OTP', echo: true }] } : challenge,
    )
  })
  const wrapper = mount(SshChallengePanel, { props: { id: challenge.id } })
  await flushPromises()
  expect(wrapper.find('img').exists()).toBe(false)
  expect(wrapper.text()).not.toContain('\u202e')
  const fields = wrapper.findAll('input[type=password]')
  expect(fields).toHaveLength(2)
  await fields[0].setValue('1')
  await fields[1].setValue('fixture-answer')
  expect(posts).toHaveLength(0)
  await Promise.all([wrapper.get('form').trigger('submit'), wrapper.get('form').trigger('submit')])
  await flushPromises()
  expect(posts).toHaveLength(1)
  expect(posts[0].headers).toMatchObject({ 'X-CSRF-Token': 'browser-only' })
  expect(JSON.parse(String(posts[0].body))).toEqual({
    round: 1,
    answers: ['1', '', 'fixture-answer'],
  })
  expect(wrapper.get('input').element.value).toBe('')
  expect(wrapper.text()).toContain('OTP')
  clearSession()
  await flushPromises()
  expect(wrapper.find('input').exists()).toBe(false)
})

it('pauses list and detail requests in a hidden tab and refreshes on return', async () => {
  vi.useFakeTimers()
  let hidden = false
  vi.spyOn(document, 'hidden', 'get').mockImplementation(() => hidden)
  const id = '4405ae64-2a21-43d6-89df-a13f35182bb9'
  const list = vi
    .spyOn(api, 'listSshChallenges')
    .mockResolvedValue({ challenges: [{ ...challenge, id }] })
  const detail = vi.spyOn(api, 'getSshChallenge').mockResolvedValue({ ...challenge, id })
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/ssh-verification', component: SshVerificationPage }],
  })
  await router.push('/ssh-verification#connection=' + id)
  const page = mount(SshVerificationPage, { global: { plugins: [router] } })
  await flushPromises()
  await page.get('input').setValue('first')
  hidden = true
  document.dispatchEvent(new Event('visibilitychange'))
  await vi.advanceTimersByTimeAsync(30_000)
  expect(list).toHaveBeenCalledTimes(1)
  expect(detail).toHaveBeenCalledTimes(1)
  hidden = false
  document.dispatchEvent(new Event('visibilitychange'))
  await flushPromises()
  expect(list).toHaveBeenCalledTimes(2)
  expect(detail).toHaveBeenCalledTimes(2)
  expect(page.get('input').element.value).toBe('first')
})

it('does not retransmit after losing the answer response and lets the owner reject', async () => {
  vi.spyOn(api, 'getSshChallenge').mockResolvedValue(challenge)
  const answer = vi.spyOn(api, 'answerSshChallenge').mockRejectedValue(new Error('untrusted-error'))
  const reject = vi.spyOn(api, 'rejectSshChallenge').mockResolvedValue(undefined)
  const wrapper = mount(SshChallengePanel, { props: { id: challenge.id } })
  await flushPromises()
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  expect(wrapper.text()).not.toContain('untrusted-error')
  expect(answer).toHaveBeenCalledTimes(1)
  await wrapper.get('button[type=button]').trigger('click')
  expect(reject).toHaveBeenCalledWith(challenge.id)
})

it('does not allow stale asynchronous detection to verify a new application version', async () => {
  vi.useFakeTimers()
  vi.spyOn(api, 'startSshCheck').mockResolvedValue({
    check_id: 'c',
    status: 'pending',
    challenge_id: 'q',
  })
  vi.spyOn(api, 'getSshCheck').mockResolvedValue({ check_id: 'c', status: 'succeeded' })
  const read = vi
    .spyOn(api, 'getApplication')
    .mockResolvedValue({ id: 'a', config_version: 8 } as Awaited<
      ReturnType<typeof api.getApplication>
    >)
  const check = checkHarness()
  const promise = check.checkConnection('ws', 'a', { interactive_auth: 'if_requested' }, 7)
  const stale = expect(promise).rejects.toMatchObject({ code: 'CONFLICT' })
  await flushPromises()
  expect(check.pending.value).toEqual({ challenge: 'q' })
  await vi.advanceTimersByTimeAsync(1000)
  await stale
  expect(read).toHaveBeenCalledOnce()
})

it('cancels the correct job even if the dialog closes before the POST completes', async () => {
  vi.spyOn(api, 'startSshCheck').mockResolvedValue({ check_id: 'c', status: 'pending' })
  const cancel = vi
    .spyOn(api, 'cancelSshCheck')
    .mockResolvedValue({ check_id: 'c', status: 'cancelled' })
  const check = checkHarness()
  const promise = check.checkConnection('ws', 'a', { profile: 'jumpserver' })
  check.cancelCheck()
  await expect(promise).rejects.toMatchObject({ code: 'CANCELLED' })
  expect(cancel).toHaveBeenCalledWith('ws', 'a', 'c')
})

it('preserves a fixed JumpServer asset but excludes asset and reuse from the human menu', () => {
  expect(sshDraft().policy).toBe('off')
  const direct = {
    mode: 'direct',
    account: 'deploy',
    asset_id: '4405ae64-2a21-43d6-89df-a13f35182bb9',
  }
  const draft = sshDraft({ jumpserver: direct, ssh_reuse: true }, true)
  expect(sshConfig(draft, true, 'dev')).toMatchObject({
    profile: 'jumpserver',
    jumpserver: direct,
    interactive_auth: 'require_input',
    interactive_timeout_seconds: 120,
    ssh_reuse: true,
  })
  for (const patch of [
    { assetId: 'invalid' },
    { account: 'a@b' },
    { account: 'a#b' },
    { seconds: 301 },
    { account: '用'.repeat(12) },
  ]) {
    expect(() =>
      sshConfig({ ...draft, ...patch, seconds: String(patch.seconds ?? 120) }, true, 'dev'),
    ).toThrow()
  }
  expect(sshConfig({ ...draft, mode: 'menu' }, true, 'dev')).toEqual({
    profile: 'jumpserver',
    interactive_auth: 'require_input',
    interactive_timeout_seconds: 120,
    ssh_reuse: false,
    jumpserver: { mode: 'menu' },
  })
})
function checkHarness() {
  let check!: ReturnType<typeof useSshCheck>
  mount({
    setup() {
      check = useSshCheck()
    },
    template: '<div/>',
  })
  return check
}

it('keeps generated verification opt-in and validates automatic submission against the SSH policy', () => {
  const original = sshDraft({}, true)
  expect(sshConfig(original, true, 'dev')).not.toHaveProperty('totp_mode')
  const generated = sshDraft({ totp_mode: 'confirm' }, true)
  expect(() => sshConfig(generated, true, 'dev')).toThrow()
  generated.totpCredentialId = 'private'
  expect(sshConfig(generated, true, 'dev')).toMatchObject({ totp_mode: 'confirm' })
  generated.totpMode = 'auto'
  expect(() => sshConfig(generated, true, 'dev')).toThrow()
  generated.policy = 'if_requested'
  const config = sshConfig(generated, true, 'dev')
  expect(config).toMatchObject({ totp_mode: 'auto' })
  expect(JSON.stringify(config)).not.toContain('private')
  expect(sshConfig(generated, false, 'dev')).not.toHaveProperty('totp_mode')
})

it('requires a click and sends only the round and confirmation for a generated SSH answer', async () => {
  const posts: RequestInit[] = []
  vi.stubGlobal('fetch', async (path: string, init: RequestInit) => {
    if (path.endsWith('/answer')) {
      posts.push(init)
      return new Response(null, { status: 204 })
    }
    return json({
      ...challenge,
      confirm_totp: true,
      prompts: [{ text: '[OTP Code]: ', echo: true }],
    })
  })
  const wrapper = mount(SshChallengePanel, { props: { id: challenge.id } })
  await flushPromises()
  expect(wrapper.find('input').exists()).toBe(false)
  expect(posts).toHaveLength(0)
  await wrapper.get('form').trigger('submit')
  await flushPromises()
  expect(posts).toHaveLength(1)
  expect(JSON.parse(String(posts[0].body))).toEqual({ round: 1, confirm_totp: true })
})
