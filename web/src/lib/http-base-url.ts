/** UI input becomes the normalized origin and base path used by the native HTTP application. */
export function parseHttpBaseUrl(value: string) {
  const text = value.trim()
  if (
    !/^https?:\/\//i.test(text) ||
    text.includes('\\') ||
    [...text].some((char) => char.charCodeAt(0) <= 32 || char.charCodeAt(0) === 127)
  )
    throw new Error('Enter an HTTP or HTTPS API base URL.')
  const rawPath = text.replace(/^https?:\/\/[^/]+/i, '')
  if (/(^|\/)\.{1,2}(\/|$)|%(2e|2f|5c|00|0d|0a)/i.test(rawPath))
    throw new Error('The API base URL must not contain path traversal.')
  let url: URL
  try {
    url = new URL(text)
  } catch {
    throw new Error('Enter an HTTP or HTTPS API base URL.')
  }
  if (url.username || url.password || text.includes('?') || text.includes('#'))
    throw new Error('The API base URL must not contain credentials, a query or a fragment.')
  return {
    scheme: url.protocol.slice(0, -1),
    host: url.hostname.replace(/^\[|\]$/g, ''),
    port: Number(url.port || (url.protocol === 'https:' ? 443 : 80)),
    allowed_path_prefix: url.pathname.replace(/\/+$/, '') || '/',
  }
}

export function formatHttpBaseUrl(config: Record<string, unknown>): string {
  const scheme = String(config.scheme || 'https')
  let host = String(config.host || '')
  if (!host) return ''
  if (host.includes(':') && !host.startsWith('[')) host = `[${host}]`
  const port = Number(config.port || (scheme === 'https' ? 443 : 80))
  const suffix = port === (scheme === 'https' ? 443 : 80) ? '' : `:${port}`
  const path = String(config.allowed_path_prefix || '/').replace(/\/+$/, '')
  return `${scheme}://${host}${suffix}${path}`
}
