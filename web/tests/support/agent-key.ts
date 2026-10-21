import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

// Explicitly public test fixtures, never a real Agent's private key.
const directory = resolve(import.meta.dirname, '../../../fixtures/agent-identity')
export const agentPublicJwk = JSON.parse(readFileSync(resolve(directory, 'ec-public.jwk'), 'utf8'))
export const agentJkt = readFileSync(resolve(directory, 'jkt.txt'), 'utf8').trim()
