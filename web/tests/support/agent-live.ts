import type { APIRequestContext } from '@playwright/test'
import { createHash, createPrivateKey, randomUUID, sign } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { agentPublicJwk } from './agent-key'

const fixtures = resolve(import.meta.dirname, '../../../fixtures/agent-identity')
const privateKey = createPrivateKey(readFileSync(join(fixtures, 'ec-private.pem')))

export async function agentServerEnv(directory: string, origin: string) {
  const privateFile = join(directory, 'agent-signer.pem')
  const ringFile = join(directory, 'agent-keyring.json')
  await writeFile(privateFile, readFileSync(join(fixtures, 'rsa-private.pem')), { mode: 0o600 })
  await writeFile(
    ringFile,
    JSON.stringify({
      active_kid: 'fixture-agent-key',
      signing_private_key_file: privateFile,
      verification_keys: [
        { kid: 'fixture-agent-key', public_key_pem_file: join(fixtures, 'rsa-public.pem') },
      ],
    }),
  )
  return {
    VEILWAY_DEV_MODE: 'true',
    VEILWAY_AGENT_ISSUER: 'https://issuer.gateway.test',
    VEILWAY_AGENT_PUBLIC_BASE_URL: origin,
    VEILWAY_AGENT_KEYRING_PATH: ringFile,
  }
}

// A fresh ES256 proof on each HTTP attempt, signed independently of Rust.
// HTTP is used only with an explicit development loopback origin.
export async function agentRequest(
  request: APIRequestContext,
  origin: string,
  path: string,
  credential: { accessToken?: string; mcpSessionId?: string },
  data: unknown,
) {
  let nonce: string | undefined
  for (let attempt = 0; attempt < 2; attempt++) {
    const accessToken = credential.accessToken
    const header = { typ: 'dpop+jwt', alg: 'ES256', jwk: agentPublicJwk }
    const claims = {
      jti: randomUUID(),
      htm: 'POST',
      htu: `${origin}${path}`,
      iat: Math.floor(Date.now() / 1000),
      ...(nonce ? { nonce } : {}),
      ...(accessToken
        ? { ath: createHash('sha256').update(accessToken, 'ascii').digest('base64url') }
        : {}),
    }
    const unsigned = `${Buffer.from(JSON.stringify(header)).toString('base64url')}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}`
    const proof = `${unsigned}.${sign('sha256', Buffer.from(unsigned), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`
    const response = await request.post(`${origin}${path}`, {
      headers: {
        ...(accessToken ? { authorization: `DPoP ${accessToken}` } : {}),
        ...(credential.mcpSessionId ? { 'MCP-Session-Id': credential.mcpSessionId } : {}),
        dpop: proof,
        ...(path === '/mcp' ? { 'MCP-Protocol-Version': '2025-06-18' } : {}),
      },
      data,
    })
    if (
      attempt === 0 &&
      [400, 401].includes(response.status()) &&
      response.headers()['dpop-nonce'] &&
      (await response.json()).error === 'use_dpop_nonce'
    ) {
      nonce = response.headers()['dpop-nonce']
      continue
    }
    return response
  }
  throw new Error('Nonce exchange did not produce a response')
}
