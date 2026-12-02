// Proof client shared by the verifier app (desktop) and the offload service.
// Reads ONE JSON job from stdin (the OMD session cookie travels only here, never in argv,
// env or logs) and prints ONE line "FD_SUBMISSION <json>" on stdout (the submission for the forum's /api/inscricao/prova).
//
// Job: {cookieStr, url, matchRegex, redactionRegex, nonce, purpose, attestorUrl,
//       ticket? (forum attestor-access ticket) | authKeyFile?, authId?, hostWhitelist?, extraRootCaFile? (DEV ONLY)}
// Env: ATTESTOR_CORE = path to the (patched) attestor-core checkout with its node_modules.
// Run: node --experimental-strip-types --no-warnings prove.mts < job.json
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const core = process.env.ATTESTOR_CORE
if(!core) throw new Error('ATTESTOR_CORE not set')
const imp = (p: string) => import(pathToFileURL(join(core, p)).href)

const job = JSON.parse(readFileSync(0, 'utf8'))
for(const k of ['cookieStr', 'url', 'matchRegex', 'redactionRegex', 'nonce', 'purpose', 'attestorUrl']) {
	if(typeof job[k] !== 'string' || !job[k]) throw new Error('job field missing: ' + k)
}
if(!/^[0-9a-f]{32}$/.test(job.nonce)) throw new Error('nonce must be 32 hex chars')

const g = globalThis as any
if(job.extraRootCaFile) { // DEV ONLY: trust the synthetic mock server's self-signed cert
	g.TLS_ADDITIONAL_ROOT_CA_LIST ||= []
	g.TLS_ADDITIONAL_ROOT_CA_LIST.push(readFileSync(job.extraRootCaFile, 'utf8'))
}
const { setCryptoImplementation } = await imp('node_modules/@reclaimprotocol/tls/lib/index.js')
const { webcryptoCrypto } = await imp('node_modules/@reclaimprotocol/tls/lib/crypto/webcrypto.js')
setCryptoImplementation(webcryptoCrypto)
const { createClaimOnAttestor, AttestorClient } = await imp('src/client/index.ts')
const { logger, createAuthRequest } = await imp('src/utils/index.ts')
const { Wallet } = await imp('node_modules/ethers/lib.esm/index.js')
logger.level = 'silent'

const owner = Wallet.createRandom() // throwaway; binding is by the forum's nonce
// Auth towards the attestor: either the forum's per-challenge access ticket (verifier app;
// no embedded key) or the provider's signing key (offload service).
let authRequest: any
if(job.ticket) {
	const t = /^fdt1:([0-9a-f]{32}):(\d{1,12}):[0-9a-f]{64}$/.exec(job.ticket)
	if(!t || t[1] !== job.nonce) throw new Error('ticket does not match the challenge')
	authRequest = { data: { id: job.ticket, createdAt: Math.floor(Date.now() / 1000), expiresAt: Number(t[2]),
		hostWhitelist: job.hostWhitelist || [new URL(job.url).hostname] }, signature: new Uint8Array(0) }
} else if(job.authKeyFile) {
	authRequest = await createAuthRequest({ id: job.authId || 'verifier', hostWhitelist: job.hostWhitelist || [new URL(job.url).hostname] },
		readFileSync(job.authKeyFile, 'utf8').trim())
}
const client = new AttestorClient({ logger, url: job.attestorUrl, authRequest })
let out: any, failed: any
try {
	await client.waitForInit()
	const r = await createClaimOnAttestor({
		name: 'http',
		params: {
			url: job.url, method: 'GET',
			responseMatches: [{ type: 'regex', value: job.matchRegex }],
			// Only the regex match (label + number) is revealed, and only to the independent
			// attestor; it replaces the number by a keyed nullifier before signing
			// (FD_NULLIFIER_KEY). Everything else on the page stays hidden from everyone.
			responseRedactions: [{ regex: job.redactionRegex }],
		},
		secretParams: { cookieStr: job.cookieStr },
		context: { nonce: job.nonce, purpose: job.purpose },
		ownerPrivateKey: owner.privateKey,
		client, zkEngine: 'gnark', maxRetries: 1,
	})
	if(r.error) throw new Error('attestor error')
	const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64')
	const c = r.claim
	out = { v: 1,
		claim: { provider: c.provider, parameters: c.parameters, owner: c.owner, timestampS: c.timestampS,
			context: c.context, identifier: c.identifier, epoch: c.epoch },
		signatures: { attestorAddress: r.signatures.attestorAddress, claimSignature: b64(r.signatures.claimSignature) } }
} catch(e) { failed = e }
await client.terminateConnection().catch(() => {})
if(failed) { process.stderr.write('PROOF_FAILED' + (process.env.FD_PROVER_DEBUG ? ' ' + String(failed?.stack || failed) : '') + '\n'); process.exit(1) }
// the native gnark library prints status lines on stdout: tag our single result line
process.stdout.write('FD_SUBMISSION ' + JSON.stringify(out) + '\n')
process.exit(0)
