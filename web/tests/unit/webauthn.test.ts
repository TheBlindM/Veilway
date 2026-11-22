import { afterEach, beforeEach, expect, it, vi } from 'vitest'

const buffer = (values: number[]) => new Uint8Array(values).buffer

function installPasskeyEnvironment(create: () => Promise<unknown>, get: () => Promise<unknown>) {
  Object.defineProperty(window, 'isSecureContext', { configurable: true, value: true })
  Object.defineProperty(window, 'PublicKeyCredential', {
    configurable: true,
    value: class PublicKeyCredential {},
  })
  Object.defineProperty(navigator, 'credentials', {
    configurable: true,
    value: { create: vi.fn(create), get: vi.fn(get) },
  })
}

const registrationOptions = {
  challenge: 'AQID',
  rp: { id: 'console.example.com', name: 'Veilway' },
  user: { id: 'BAUG', name: 'admin', displayName: 'Administrator' },
  pubKeyCredParams: [{ type: 'public-key' as const, alg: -7 }],
  excludeCredentials: [{ type: 'public-key' as const, id: 'AQID' }],
}

const requestOptions = {
  challenge: 'AQID',
  rpId: 'console.example.com',
  allowCredentials: [{ type: 'public-key' as const, id: 'AQID' }],
  userVerification: 'required' as const,
}

beforeEach(() => {
  vi.resetModules()
})

afterEach(() => {
  vi.restoreAllMocks()
  Reflect.deleteProperty(window, 'isSecureContext')
  Reflect.deleteProperty(window, 'PublicKeyCredential')
  Reflect.deleteProperty(navigator, 'credentials')
})

it('converts base64url options to buffers and serializes a created passkey', async () => {
  const create = vi.fn(async (options?: CredentialCreationOptions) => {
    void options
    return {
      id: 'credential-1',
      rawId: buffer([1, 2, 3]),
      type: 'public-key',
      response: {
        clientDataJSON: buffer([4, 5]),
        attestationObject: buffer([6, 7, 8]),
        getTransports: () => ['internal', 'hybrid'],
      },
      getClientExtensionResults: () => ({}),
      authenticatorAttachment: 'platform',
    }
  })
  installPasskeyEnvironment(create, async () => {
    throw new Error('unexpected get')
  })
  const { createPasskey } = await import('../../src/lib/webauthn')
  const credential = await createPasskey(registrationOptions)

  const passed = create.mock.calls[0]![0] as { publicKey: PublicKeyCredentialCreationOptions }
  expect(new Uint8Array(passed.publicKey.challenge as ArrayBuffer)).toEqual(
    new Uint8Array([1, 2, 3]),
  )
  expect(new Uint8Array(passed.publicKey.user.id as ArrayBuffer)).toEqual(new Uint8Array([4, 5, 6]))
  expect(new Uint8Array(passed.publicKey.excludeCredentials?.[0]?.id as ArrayBuffer)).toEqual(
    new Uint8Array([1, 2, 3]),
  )
  expect(credential.rawId).toBe('AQID')
  expect(credential.transports).toEqual(['internal', 'hybrid'])
  expect(credential.response.clientDataJSON).toBe('BAU')
  expect(credential.response.attestationObject).toBe('BgcI')
})

it('serializes an assertion and maps a cancelled ceremony to a clear message', async () => {
  const get = vi.fn(async () => ({
    id: 'credential-1',
    rawId: buffer([1, 2, 3]),
    type: 'public-key',
    response: {
      clientDataJSON: buffer([9]),
      authenticatorData: buffer([10, 11]),
      signature: buffer([12, 13]),
      userHandle: buffer([14]),
    },
    getClientExtensionResults: () => ({}),
    authenticatorAttachment: null,
  }))
  installPasskeyEnvironment(async () => {
    throw new Error('unexpected create')
  }, get)
  const { getPasskey } = await import('../../src/lib/webauthn')
  const credential = await getPasskey(requestOptions)
  expect(credential.response.clientDataJSON).toBe('CQ')
  expect(credential.response.authenticatorData).toBe('Cgs')
  expect(credential.response.signature).toBe('DA0')
  expect(credential.response.userHandle).toBe('Dg')

  get.mockRejectedValueOnce(new DOMException('cancelled', 'NotAllowedError'))
  await expect(getPasskey(requestOptions)).rejects.toThrow('cancelled or timed out')
})
