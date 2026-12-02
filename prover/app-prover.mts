// Verifier app prover (runs in an Electron utility process, plain Node environment).
// Same claim as ../../prover/prove.mts, but with static imports so it can be bundled.
// Receives ONE job by message; the OMD cookie lives only in this process's memory.
import { setCryptoImplementation } from 'attestor-core/node_modules/@reclaimprotocol/tls/lib/index.js'
import { webcryptoCrypto } from 'attestor-core/node_modules/@reclaimprotocol/tls/lib/crypto/webcrypto.js'
import { createClaimOnAttestor, AttestorClient } from 'attestor-core/src/client/index.ts'
import { logger } from 'attestor-core/src/utils/index.ts'
import { Wallet } from 'ethers'
import { WebSocket as WsWebSocket } from 'ws'

setCryptoImplementation(webcryptoCrypto)
// Electron 33's utility process runs Node 20, which has no global WebSocket (Node 22 does);
// attestor-core's client calls `new WebSocket(url)`. Use the `ws` package attestor-core depends on.
if(typeof (globalThis as any).WebSocket === 'undefined') (globalThis as any).WebSocket = WsWebSocket
declare const __FD_DEV__: boolean
// DEV BUILDS ONLY (FD_DEV_BUILD=1 at bundle time): trust the synthetic mock OMD's test CA.
if(__FD_DEV__ && process.env.FD_DEV_EXTRA_CA) {
	const g = globalThis as any
	g.TLS_ADDITIONAL_ROOT_CA_LIST ||= []
	g.TLS_ADDITIONAL_ROOT_CA_LIST.push((await import('node:fs')).readFileSync(process.env.FD_DEV_EXTRA_CA, 'utf8'))
}
logger.level = 'silent'

export type Job = { cookieStr: string, url: string, matchRegex: string, redactionRegex: string,
	nonce: string, purpose: string, attestorUrl: string, ticket: string }

export async function prove(job: Job) {
	for(const k of ['cookieStr', 'url', 'matchRegex', 'redactionRegex', 'nonce', 'purpose', 'attestorUrl', 'ticket'] as const) {
		if(typeof job[k] !== 'string' || !job[k]) throw new Error('job field missing: ' + k)
	}
	if(!/^[0-9a-f]{32}$/.test(job.nonce)) throw new Error('bad nonce')
	const t = /^fdt1:([0-9a-f]{32}):(\d{1,12}):[0-9a-f]{64}$/.exec(job.ticket)
	if(!t || t[1] !== job.nonce) throw new Error('ticket does not match the challenge')
	const authRequest: any = { data: { id: job.ticket, createdAt: Math.floor(Date.now() / 1000), expiresAt: Number(t[2]),
		hostWhitelist: [new URL(job.url).hostname] }, signature: new Uint8Array(0) }
	const client = new AttestorClient({ logger, url: job.attestorUrl, authRequest })
	try {
		await client.waitForInit()
		const r = await createClaimOnAttestor({
			name: 'http',
			params: { url: job.url, method: 'GET', responseMatches: [{ type: 'regex', value: job.matchRegex }],
				// only the regex match is revealed, and only to the attestor (which signs a keyed nullifier)
				responseRedactions: [{ regex: job.redactionRegex }] },
			secretParams: { cookieStr: job.cookieStr },
			context: { nonce: job.nonce, purpose: job.purpose },
			ownerPrivateKey: Wallet.createRandom().privateKey,
			client, zkEngine: 'gnark', maxRetries: 1,
		} as any)
		if(r.error) throw new Error('attestor error')
		const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64')
		const c = r.claim
		return { v: 1, claim: { provider: c.provider, parameters: c.parameters, owner: c.owner, timestampS: c.timestampS,
			context: c.context, identifier: c.identifier, epoch: c.epoch },
		signatures: { attestorAddress: r.signatures.attestorAddress, claimSignature: b64(r.signatures.claimSignature) } }
	} finally {
		await client.terminateConnection().catch(() => {})
	}
}

// Electron utility process entry: one job in, one result out, then exit.
const port = (process as any).parentPort
if(port) {
	port.once('message', async (e: any) => {
		const job = e.data as Job
		try { port.postMessage({ ok: true, submission: await prove(job) }) }
		catch(err: any) { port.postMessage({ ok: false, error: process.env.FD_PROVER_DEBUG ? String(err?.stack || err) : 'proof-failed' }) }
		job.cookieStr = ''
		setTimeout(() => process.exit(0), 50)
	})
}
