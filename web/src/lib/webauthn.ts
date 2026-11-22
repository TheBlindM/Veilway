/**
 * WebAuthn browser adapter.
 *
 * The server speaks JSON with base64url-encoded binary fields. This module
 * converts those options into the ArrayBuffer shape `navigator.credentials`
 * expects and serializes the resulting credential back into the standard
 * JSON shape the server verifies.
 */

export interface RegistrationOptions {
  challenge: string
  rp: { id: string; name: string }
  user: { id: string; name: string; displayName: string }
  pubKeyCredParams: { type: 'public-key'; alg: number }[]
  timeout?: number
  attestation?: AttestationConveyancePreference
  authenticatorSelection?: AuthenticatorSelectionCriteria
  excludeCredentials?: { type: 'public-key'; id: string }[]
}

export interface RequestOptions {
  challenge: string
  rpId: string
  allowCredentials?: { type: 'public-key'; id: string }[]
  userVerification?: UserVerificationRequirement
  timeout?: number
}

export interface PasskeyRegistrationOptions {
  ceremony_id: string
  publicKey: RegistrationOptions
}

export interface PasskeyLoginOptions {
  ceremony_id: string
  publicKey: RequestOptions
}

export interface SerializedCredential {
  id: string
  rawId: string
  type: string
  transports?: string[]
  response: Record<string, string | string[] | null>
  clientExtensionResults?: unknown
  authenticatorAttachment?: string | null
}

export function passkeysSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    Boolean(window.isSecureContext) &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator.credentials?.create === 'function'
  )
}

function decode(value: string): ArrayBuffer {
  const padding = value.length % 4 === 0 ? '' : '='.repeat(4 - (value.length % 4))
  const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/') + padding)
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index)
  return bytes.buffer
}

function encode(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer)
  let binary = ''
  // Avoid argument-list limits on large attestation objects.
  for (let index = 0; index < bytes.length; index += 0x8000)
    binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000))
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function passkeyError(error: unknown): Error {
  if (error instanceof DOMException) {
    switch (error.name) {
      case 'NotAllowedError':
        return new Error('The passkey request was cancelled or timed out. Try again.')
      case 'InvalidStateError':
        return new Error('This passkey is already registered to your account.')
      case 'SecurityError':
        return new Error('Passkeys require HTTPS or a localhost origin.')
      case 'NotSupportedError':
        return new Error('This browser or device does not support passkeys.')
    }
  }
  return error instanceof Error ? error : new Error('The passkey request failed.')
}

export async function createPasskey(options: RegistrationOptions): Promise<SerializedCredential> {
  if (!passkeysSupported()) throw new Error('Passkeys are not supported in this browser.')
  const publicKey = {
    ...options,
    challenge: decode(options.challenge),
    user: { ...options.user, id: decode(options.user.id) },
    excludeCredentials: options.excludeCredentials?.map((credential) => ({
      ...credential,
      id: decode(credential.id),
    })),
  } as unknown as PublicKeyCredentialCreationOptions
  let credential: Credential | null
  try {
    credential = await navigator.credentials.create({ publicKey })
  } catch (error) {
    throw passkeyError(error)
  }
  if (!credential || credential.type !== 'public-key')
    throw new Error('The browser returned no passkey.')
  const attestation = credential as PublicKeyCredential
  const response = attestation.response as AuthenticatorAttestationResponse
  return {
    id: attestation.id,
    rawId: encode(attestation.rawId),
    type: attestation.type,
    transports: response.getTransports?.() ?? [],
    response: {
      clientDataJSON: encode(response.clientDataJSON),
      attestationObject: encode(response.attestationObject),
      transports: response.getTransports?.() ?? [],
    },
    clientExtensionResults: attestation.getClientExtensionResults(),
    authenticatorAttachment: attestation.authenticatorAttachment,
  }
}

export async function getPasskey(options: RequestOptions): Promise<SerializedCredential> {
  if (!passkeysSupported()) throw new Error('Passkeys are not supported in this browser.')
  const publicKey = {
    ...options,
    challenge: decode(options.challenge),
    allowCredentials: options.allowCredentials?.map((credential) => ({
      ...credential,
      id: decode(credential.id),
    })),
  } as unknown as PublicKeyCredentialRequestOptions
  let credential: Credential | null
  try {
    credential = await navigator.credentials.get({ publicKey })
  } catch (error) {
    throw passkeyError(error)
  }
  if (!credential || credential.type !== 'public-key')
    throw new Error('The browser returned no passkey.')
  const assertion = credential as PublicKeyCredential
  const response = assertion.response as AuthenticatorAssertionResponse
  return {
    id: assertion.id,
    rawId: encode(assertion.rawId),
    type: assertion.type,
    response: {
      clientDataJSON: encode(response.clientDataJSON),
      authenticatorData: encode(response.authenticatorData),
      signature: encode(response.signature),
      userHandle: response.userHandle ? encode(response.userHandle) : null,
    },
    clientExtensionResults: assertion.getClientExtensionResults(),
    authenticatorAttachment: assertion.authenticatorAttachment,
  }
}
