// Independent Node/OpenSSL standards vectors for Rust's public identity API.
// Uses only explicitly labelled test fixture keys, never production material.
import { readFileSync, writeFileSync } from 'node:fs';
import { createPrivateKey, createHash, sign } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const fixture = (name) => readFileSync(new URL(`../../../fixtures/agent-identity/${name}`, import.meta.url));
const rsa = createPrivateKey(fixture('rsa-private.pem'));
const next = createPrivateKey(fixture('rsa-next-private.pem'));
const ec = createPrivateKey(fixture('ec-private.pem'));
const jwk = JSON.parse(fixture('ec-public.jwk'));
const jkt = createHash('sha256').update(JSON.stringify({ crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y })).digest('base64url');
const nonce = 'n'.repeat(43);
const claims = {
  iss: 'https://issuer.example/agent', aud: 'https://gateway.example/agent',
  sub: '11111111-1111-4111-8111-111111111111', client_id: '22222222-2222-4222-8222-222222222222',
  jti: '33333333-3333-4333-8333-333333333333', iat: 2_000_000_000, nbf: 2_000_000_000, exp: 2_000_000_120,
  scope: 'mcp:access proxy:access', cnf: { jkt }, workspace_id: '44444444-4444-4444-8444-444444444444', run_id: 'public-vector-run',
};
const jwtHeader = { typ: 'at+jwt', alg: 'RS256', kid: 'current' };
const proofHeader = { typ: 'dpop+jwt', alg: 'ES256', jwk };
function compact(header, payload, key = rsa) {
  const input = [header, payload].map((value) => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url')).join('.');
  return `${input}.${sign('sha256', Buffer.from(input), key === ec ? { key, dsaEncoding: 'ieee-p1363' } : key).toString('base64url')}`;
}
const jwt = compact(jwtHeader, claims);
const resourceClaims = { jti: 'resource-proof-unique-0001', htm: 'POST', htu: 'https://gateway.example/mcp', iat: claims.iat, nonce, ath: createHash('sha256').update(jwt, 'ascii').digest('base64url') };
const bootstrapClaims = { jti: 'bootstrap-proof-unique-0001', htm: 'POST', htu: 'https://gateway.example/api/v1/sessions', iat: claims.iat, nonce };
const invalidJwt = {};
const invalidProof = {};
const jwtCase = (name, header = jwtHeader, body = claims, key = rsa) => { invalidJwt[name] = compact(header, body, key); };
const proofCase = (name, header = proofHeader, body = resourceClaims) => { invalidProof[name] = compact(header, body, ec); };

for (const [name, patch] of Object.entries({ wrong_alg: { alg: 'HS256' }, none: { alg: 'none' }, wrong_typ: { typ: 'JWT' }, unknown_kid: { kid: 'attacker' }, jku: { jku: 'https://attacker.invalid/keys' }, x5u: { x5u: 'https://attacker.invalid/cert' }, embedded_jwk: { jwk }, crit: { crit: [] }, unknown_header: { extra: true } })) jwtCase(name, { ...jwtHeader, ...patch });
for (const [name, patch] of Object.entries({ wrong_issuer: { iss: 'https://attacker.invalid' }, wrong_audience: { aud: 'https://other.example' }, audience_array: { aud: [claims.aud] }, negative_iat: { iat: -1 }, float_iat: { iat: 2_000_000_000.5 }, inconsistent_nbf: { nbf: claims.iat + 1 }, invalid_lifetime: { exp: claims.iat + 3601 }, inverted_lifetime: { exp: claims.iat }, unordered_scopes: { scope: 'proxy:access mcp:access' }, duplicated_scope: { scope: 'mcp:access mcp:access' }, unknown_scope: { scope: 'admin:access' }, invalid_jkt: { cnf: { jkt: 'wrong' } }, extra_confirmation: { cnf: { jkt, x: 1 } }, unknown_claim: { role: 'admin' }, invalid_uuid: { sub: 'not-a-uuid' } })) jwtCase(name, jwtHeader, { ...claims, ...patch });
jwtCase('wrong_signature', jwtHeader, claims, next);
jwtCase('duplicate_header', '{"typ":"at+jwt","alg":"RS256","kid":"current","kid":"current"}');
jwtCase('duplicate_escaped_claim', jwtHeader, JSON.stringify(claims).replace('"iss":', '"\\u0069ss":"https://issuer.example/agent","iss":'));
jwtCase('duplicate_nested_claim', jwtHeader, JSON.stringify(claims).replace(`"jkt":"${jkt}"`, `"jkt":"${jkt}","jkt":"${jkt}"`));

for (const [name, patch] of Object.entries({ wrong_alg: { alg: 'RS256' }, wrong_typ: { typ: 'JWT' }, jku: { jku: 'https://attacker.invalid' }, x5u: { x5u: 'https://attacker.invalid' }, crit: { crit: ['future'] }, private_jwk: { jwk: { ...jwk, d: 'private-material' } }, wrong_curve: { jwk: { ...jwk, crv: 'P-384' } }, off_curve: { jwk: { ...jwk, x: 'A'.repeat(43), y: 'A'.repeat(43) } }, wrong_key_ops: { jwk: { ...jwk, key_ops: ['sign'] } } })) proofCase(name, { ...proofHeader, ...patch });
for (const [name, patch] of Object.entries({ wrong_method: { htm: 'GET' }, lowercase_method: { htm: 'post' }, wrong_target: { htu: 'https://attacker.invalid/mcp' }, query_in_htu: { htu: 'https://gateway.example/mcp?x=1' }, fragment_in_htu: { htu: 'https://gateway.example/mcp#fragment' }, encoded_slash: { htu: 'https://gateway.example/mc%2Fp' }, missing_ath: { ath: null }, wrong_ath: { ath: 'A'.repeat(43) }, short_jti: { jti: 'short' }, oversized_jti: { jti: 'x'.repeat(129) }, negative_iat: { iat: -1 }, float_iat: { iat: claims.iat + 0.5 }, invalid_nonce: { nonce: 'bad\nnonce' }, unknown_claim: { extra: true } })) proofCase(name, proofHeader, { ...resourceClaims, ...patch });
proofCase('duplicate_header', JSON.stringify(proofHeader).replace('"alg":"ES256"', '"alg":"ES256","alg":"ES256"'));
proofCase('duplicate_nested_jwk', JSON.stringify(proofHeader).replace(`"x":"${jwk.x}"`, `"x":"${jwk.x}","x":"${jwk.x}"`));
proofCase('duplicate_proof_jti', proofHeader, JSON.stringify(resourceClaims).replace('"jti":', '"jti":"resource-proof-unique-0001","jti":'));
proofCase('null_jwk_algorithm', { ...proofHeader, jwk: { ...jwk, alg: null } });
proofCase('null_nonce', proofHeader, { ...resourceClaims, nonce: null });
const signedProof = compact(proofHeader, resourceClaims, ec);
invalidProof.tampered_signature = signedProof.slice(0, -5) + 'AAAAA';
invalidProof.oversized = 'x'.repeat(8193);

const result = { claims, jkt, nonce, jwt, nextJwt: compact({ ...jwtHeader, kid: 'next' }, claims, next), applicationTypJwt: compact({ ...jwtHeader, typ: 'application/at+jwt' }, claims), proof: signedProof,
  bootstrapProof: compact(proofHeader, bootstrapClaims, ec),
  bootstrapNoNonce: compact(proofHeader, { ...bootstrapClaims, nonce: undefined }, ec),
  optionalJwkMetadata: { ...jwk, alg: 'ES256', use: 'sig', key_ops: ['verify'], kid: 'sender' },
  invalidJwt, invalidProof };
const output = new URL('../../../crates/veilway-identity/tests/fixtures/agent-vectors.json', import.meta.url);
writeFileSync(output, JSON.stringify(result, null, 2) + '\n');
console.log(`Wrote independent public API vectors to ${fileURLToPath(output)}`);
