import { expect, it } from 'vitest'
import { parseHttpBaseUrl, formatHttpBaseUrl } from '../../src/lib/http-base-url'

it.each([
  [
    'https://api.example.test/v1/',
    { scheme: 'https', host: 'api.example.test', port: 443, allowed_path_prefix: '/v1' },
  ],
  [
    'http://127.0.0.1:8089/',
    { scheme: 'http', host: '127.0.0.1', port: 8089, allowed_path_prefix: '/' },
  ],
  [
    'https://[::1]:8443/api',
    { scheme: 'https', host: '::1', port: 8443, allowed_path_prefix: '/api' },
  ],
])('normalizes the API base URL %s', (input, expected) => {
  expect(parseHttpBaseUrl(input)).toEqual(expected)
  expect(parseHttpBaseUrl(formatHttpBaseUrl(expected))).toEqual(expected)
})

it.each([
  'api.example.test/v1',
  '/v1',
  'https://',
  'https://user:password@api.example.test/v1',
  'https://api.example.test/v1?key=secret',
  'https://api.example.test/v1#fragment',
  'https://api.example.test/v1/../admin',
  'https://api.example.test/v1/%2e%2e/admin',
  'https://api.example.test/v1\\admin',
])('rejects an ambiguous or escaped API base URL: %s', (input) => {
  expect(() => parseHttpBaseUrl(input)).toThrow()
})
