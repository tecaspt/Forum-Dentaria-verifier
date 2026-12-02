// Production launcher for the patched attestor-core (run with cwd = attestor-core checkout).
// Run by the INDEPENDENT verification operator, never by the forum operator: it holds the
// attestor signing key and FD_NULLIFIER_KEY. Trusts NO extra root certificates and refuses
// unsafe settings.
const env = process.env
const refuse = (why: string) => { console.error('refusing to start: ' + why); process.exit(1) }
if(env.ELASTIC_APM_SERVER_URL || env.ELASTIC_APM_SECRET_TOKEN) refuse('ELASTIC_APM_* is set (telemetry)')
if(env.ALLOWED_DIRECT_HOSTS) refuse('ALLOWED_DIRECT_HOSTS bypasses public-IP checks (test only)')
if(env.HTTPS_PROXY_URL) refuse('HTTPS_PROXY_URL set')
if(!env.ATTESTOR_ALLOWED_TUNNEL_HOSTS) refuse('ATTESTOR_ALLOWED_TUNNEL_HOSTS must pin the target host(s)')
if(!/^[0-9a-f]{64}$/.test(env.FD_NULLIFIER_KEY || '')) refuse('FD_NULLIFIER_KEY (64 hex) is required: claims must never carry the plaintext cédula')
if(env.ALLOWED_OPRF_HASH_MODES !== 'none') refuse('ALLOWED_OPRF_HASH_MODES must be exactly "none"')
if(env.TOPRF_SHARE_PRIVATE_KEY || env.TOPRF_SHARE_PUBLIC_KEY) refuse('TOPRF keys must not be configured (no OPRF oracle)')
if(!env.AUTHENTICATION_PUBLIC_KEY || !/^[0-9a-f]{64}$/.test(env.FD_TOPRF_TICKET_SECRET || '')) refuse('access tickets must be required (AUTHENTICATION_PUBLIC_KEY + FD_TOPRF_TICKET_SECRET)')
if(!env.PRIVATE_KEY) refuse('PRIVATE_KEY missing')
if(!['info', 'warn', 'error'].includes(env.LOG_LEVEL || '')) refuse('LOG_LEVEL must be info, warn or error')
if(env.ATTESTOR_BIND_HOST !== '127.0.0.1') refuse('bind to 127.0.0.1 (publish via the reverse proxy)')

const { setCryptoImplementation } = await import(process.cwd() + '/node_modules/@reclaimprotocol/tls/lib/index.js')
const { webcryptoCrypto } = await import(process.cwd() + '/node_modules/@reclaimprotocol/tls/lib/crypto/webcrypto.js')
setCryptoImplementation(webcryptoCrypto)
const { createServer } = await import(process.cwd() + '/src/server/index.ts')
const wss = await createServer(+(env.PORT || 18001))
const shutdown = () => { wss.close(() => process.exit(0)); setTimeout(() => process.exit(0), 2000).unref() }
process.on('SIGTERM', shutdown); process.on('SIGINT', shutdown)
