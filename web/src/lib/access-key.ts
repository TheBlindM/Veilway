export function validAccessKeyId(id: string) {
  return (
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id) &&
    id !== '00000000-0000-0000-0000-000000000000'
  )
}
