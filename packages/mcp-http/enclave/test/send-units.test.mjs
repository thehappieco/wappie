// Sending's parts in the enclave (docs/mcp-enclave.md §17.6, §17.10, §17.11):
// the text rules against the vectors Go reads too, the limits and their
// reader copies, the fingerprints, dedupe, the enclave's own windows, the
// sealed draft (pinned key, row, plaintext), the console links, and how Go's
// answers read. send-enclave.test.mjs drives them through the whole enclave.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { bytes, hpke, seal } from '@whatserver2/client'
import { DRAFT_TEXT_MAX_CHARS as READER_DRAFT_MAX, SELF_TEXT_MAX_CHARS as READER_SELF_MAX } from '@whatserver2/mcp'
import { RelayError } from '../../internal.mjs'
import { messageURLs } from '../provider.mjs'
import { createDedupe, dedupeKey } from '../send/dedupe.mjs'
import { draftPlaintext, sealDraft } from '../send/drafts.mjs'
import { createFingerprints, pieces } from '../send/fingerprints.mjs'
import * as policy from '../send/policy.mjs'
import { clientRef, createSends, createWindows, refusedByGo, slidingWindow } from '../send/sends.mjs'
import { fromGo } from '../send/service.mjs'
import { LINK, normalizeNewlines, textRefusal } from '../send/textrules.mjs'

const vectors = JSON.parse(readFileSync(new URL('./send-text-vectors.json', import.meta.url), 'utf8')).vectors
const device = '0199b3c4-3333-7444-8555-666677778888'
const other = '0199b3c4-9999-7444-8555-666677778888'
const chatA = '5511999990000@s.whatsapp.net', chatB = '5511988880000@s.whatsapp.net', own = '5511900000001@s.whatsapp.net'

test('the text rules read the vectors Go reads, in their order (§17.10, §17.19)', () => {
  assert.ok(vectors.length >= 40)
  for (const vector of vectors) {
    assert.equal(textRefusal(vector.text), vector.draft, `${vector.name} (draft)`)
    assert.equal(textRefusal(vector.text, { links: true }), vector.self, `${vector.name} (own chat)`)
  }
  // §17.16's cases by name, so a vector file that lost them fails here.
  assert.equal(textRefusal('👩‍💻 pronto'), null, 'a ZWJ emoji passes')
  assert.equal(textRefusal('שלום ‎123'), null, 'right to left with an LRM passes')
  assert.equal(textRefusal('abc‮def'), 'text-direction controls')
  assert.equal(textRefusal('⁦x'), 'text-direction controls')
  assert.equal(normalizeNewlines('a\r\nb\rc\n'), 'a\nb\nc\n')
  assert.equal(textRefusal(42), 'control characters')
  assert.equal(LINK.flags, 'i')
})

test('the limits are §17.10\'s, frozen in the image, and the reader\'s schemas repeat the text bounds', () => {
  assert.deepEqual({ ...policy }, {
    DRAFT_TTL_MS: 86_400_000, DRAFTS_PER_HOUR: 30, DRAFTS_PENDING_MAX: 20, DRAFT_TEXT_MAX_CHARS: 4_096, DRAFT_SEALED_MAX_BYTES: 16_384,
    SELF_TEXT_MAX_CHARS: 1_000, SENDS_PER_DAY: 20, SEND_MIN_INTERVAL_MS: 30_000, DEDUPE_WINDOW_MS: 600_000,
    FP_TTL_MS: 3_600_000, FP_SHINGLES_PER_CONNECTION: 20_000, FP_ENTITIES_PER_CONNECTION: 5_000, FP_SHINGLE_WORDS: 8, FP_SHINGLES_PER_TEXT: 2_000,
    FP_TEXT_MAX_CHARS: 16_384, FP_CROSS_CHAT_MAX: 5, LIST_OUTGOING_MAX: 50,
    DRAFT_ROUTE_TIMEOUT_MS: 15_000, SEND_ROUTE_TIMEOUT_MS: 75_000, LEDGER_ROUTE_TIMEOUT_MS: 10_000,
  })
  assert.equal(READER_DRAFT_MAX, policy.DRAFT_TEXT_MAX_CHARS)
  assert.equal(READER_SELF_MAX, policy.SELF_TEXT_MAX_CHARS)
})

test('fingerprints: a copied 8-word run, PIX key or URL from chat A marks a draft to chat B; the same text to A, or to the own chat, is not marked (§17.16)', () => {
  let clock = 1_000_000
  const store = createFingerprints({ now: () => clock })
  const id = 'connection-1'
  const read = 'Oi! Segue a nova chave para o pagamento de amanhã cedo: 123e4567-e89b-42d3-a456-426614174000. Detalhes em https://pagamentos.exemplo.com.br/fatura/991?x=1'
  store.observe(id, device, chatA, read)
  const target = (keys, number = device) => ({ device: number, keys })
  // An eight-word run, with other case, spacing and punctuation.
  assert.deepEqual(store.check(id, target([chatB]), 'nova CHAVE para o pagamento de   amanhã, cedo'), [{ device_id: device, chat_key: chatA }])
  // A PIX key alone, and a URL by host and path whatever its scheme or query.
  assert.deepEqual(store.check(id, target([chatB]), 'Pix: 123E4567-E89B-42D3-A456-426614174000'), [{ device_id: device, chat_key: chatA }])
  assert.deepEqual(store.check(id, target([chatB]), 'veja pagamentos.exemplo.com.br/fatura/991'), [{ device_id: device, chat_key: chatA }])
  // The same text back to the chat it came from, under any of its keys, is no copy.
  assert.deepEqual(store.check(id, target([chatA, '1234567@lid']), read), [])
  assert.deepEqual(store.check(id, target(['1234567@lid', chatA]), 'nova chave para o pagamento de amanhã cedo'), [])
  // Another number's chat under the same key is another chat.
  assert.deepEqual(store.check(id, target([chatA], other), 'nova chave para o pagamento de amanhã cedo'), [{ device_id: device, chat_key: chatA }])
  // Seven words, a paraphrase, or text from nowhere: nothing.
  for (const text of ['nova chave para o pagamento de amanhã', 'a chave nova para pagar amanhã é outra', 'bom dia, tudo certo?']) assert.deepEqual(store.check(id, target([chatB]), text), [], text)
  // Another connection learns nothing from this one's reads.
  assert.deepEqual(store.check('connection-2', target([chatB]), read), [])
  // After an hour it is gone.
  clock += policy.FP_TTL_MS
  assert.deepEqual(store.check(id, target([chatB]), read), [])
  assert.equal(store.size(), 0)
})

test('fingerprints: entities (e-mails, phone numbers, CPF and CNPJ, amounts), dates left out, and at most five chats, most repeated first', () => {
  const kinds = text => pieces(text).map(piece => piece.split('\u0000')).filter(([kind]) => kind !== 'w')
  assert.deepEqual(kinds('Mande para Ana.Souza@Exemplo.COM hoje'), [['email', 'ana.souza@exemplo.com']])
  assert.deepEqual(kinds('ligue (11) 99999-0000'), [['digits', '11999990000'], ['digits', '999990000']])
  assert.deepEqual(kinds('CPF 123.456.789-09').filter(([kind]) => kind === 'pix'), [['pix', '12345678909']])
  assert.deepEqual(kinds('CNPJ 12.345.678/0001-90').filter(([kind]) => kind === 'pix'), [['pix', '12345678000190']])
  assert.deepEqual(kinds('total R$ 1.234,56 ou 1234,56 reais').filter(([kind]) => kind === 'amount'), [['amount', 'brl:123456']])
  assert.deepEqual(kinds('reunião 2026-10-01 e 01/10/2026 às 10:30'), [])
  assert.deepEqual(pieces(''), [])
  assert.deepEqual(pieces('um dois três quatro cinco seis sete oito').filter(piece => piece.startsWith('w')), ['w\u0000um dois três quatro cinco seis sete oito'])
  // NFKC: a full-width copy is a copy.
  const store = createFingerprints()
  store.observe('c', device, chatA, 'um dois três quatro cinco seis sete oito')
  assert.equal(store.check('c', { device, keys: [chatB] }, 'ｕｍ ｄｏｉｓ três quatro cinco seis sete oito').length, 1)
  for (let n = 0; n < 7; n++) store.observe('c', device, `chat${n}@s.whatsapp.net`, n < 3 ? 'pix 11122233344 e 55566677788' : 'pix 11122233344')
  const hits = store.check('c', { device, keys: [chatB] }, 'pix 11122233344 e 55566677788')
  assert.equal(hits.length, policy.FP_CROSS_CHAT_MAX)
  assert.deepEqual(hits.slice(0, 3).map(hit => hit.chat_key), ['chat0@s.whatsapp.net', 'chat1@s.whatsapp.net', 'chat2@s.whatsapp.net'])
})

test('fingerprints: past a budget the chat holding the most loses its least recently seen; a wipe drops the key and the entries', () => {
  const store = createFingerprints()
  const words = n => Array.from({ length: 8 }, (_, index) => `w${n}x${index}`).join(' ')
  store.observe('c', device, chatA, words(0))
  for (let n = 1; n <= policy.FP_SHINGLES_PER_CONNECTION; n++) store.observe('c', device, chatB, words(n))
  assert.equal(store.size(), policy.FP_SHINGLES_PER_CONNECTION)
  // Chat B filled the budget: it lost its own oldest, and chat A kept its one.
  assert.deepEqual(store.check('c', { device, keys: [own] }, words(0)), [{ device_id: device, chat_key: chatA }], 'the smaller chat stays')
  assert.deepEqual(store.check('c', { device, keys: [own] }, words(1)), [], 'the largest chat lost its oldest')
  assert.equal(store.check('c', { device, keys: [own] }, words(policy.FP_SHINGLES_PER_CONNECTION)).length, 1)
  store.wipe('c')
  assert.equal(store.size(), 0)
  assert.deepEqual(store.check('c', { device, keys: [own] }, words(policy.FP_SHINGLES_PER_CONNECTION)), [])
  store.observe('c', device, chatA, '')
  store.observe('c', device, null, words(1))
  assert.equal(store.size(), 0)
})

test('fingerprints: a long or flooding text from another chat never pushes out a PIX key or a link read from chat A (§17.11)', () => {
  const store = createFingerprints()
  const chatC = '5511977770000@s.whatsapp.net'
  store.observe('c', device, chatA, 'A chave nova é 123e4567-e89b-42d3-a456-426614174000, pague em banco-pix.example/boleto hoje')
  const draftToB = 'Pix 123e4567-e89b-42d3-a456-426614174000 e o link banco-pix.example/boleto'
  const marked = () => store.check('c', { device, keys: [chatB] }, draftToB)
  assert.deepEqual(marked(), [{ device_id: device, chat_key: chatA }])
  // A 60,000-character part from chat C, as open_attachment returns one.
  const document = Array.from({ length: 10_000 }, (_, index) => `p${index}`).join(' ').slice(0, 60_000)
  store.observe('c', device, chatC, document)
  assert.deepEqual(marked(), [{ device_id: device, chat_key: chatA }], 'after a long read')
  // A 64K flood of distinct words, and one of distinct entities, from chat C, again and again.
  const flood = n => Array.from({ length: 32_767 }, (_, index) => String.fromCodePoint(0x4e00 + ((index + n * 8_192) % 20_000))).join(' ')
  const entities = n => Array.from({ length: 400 }, (_, index) => { const k = n * 400 + index; return `r$${k} x${k}@exemplo.com ${10_000_000 + k}` }).join(' ')
  for (let n = 0; n < 16; n++) { store.observe('c', device, chatC, flood(n)); store.observe('c', device, chatC, entities(n)) }
  assert.deepEqual(marked(), [{ device_id: device, chat_key: chatA }], 'after the floods')
  assert.ok(store.size() <= policy.FP_SHINGLES_PER_CONNECTION + policy.FP_ENTITIES_PER_CONNECTION)
  // One text adds at most FP_SHINGLES_PER_TEXT shingles.
  const fresh = createFingerprints()
  fresh.observe('c', device, chatC, flood(0))
  assert.ok(fresh.size() <= policy.FP_SHINGLES_PER_TEXT, String(fresh.size()))
})

test('fingerprints: every pattern is linear, and a text is fingerprinted up to FP_TEXT_MAX_CHARS (its first and last halves)', () => {
  for (const unit of ['1', 'a', '%', 'a.', 'a-', 'a@', '1 (', 'r$1', 'x@y.', 'www.', 'ﷺ']) {
    const text = unit.repeat(Math.ceil(65_536 / unit.length)).slice(0, 65_536)
    const started = performance.now()
    pieces(text)
    const took = performance.now() - started
    assert.ok(took < 50, `${JSON.stringify(unit)}: ${took.toFixed(1)} ms`)
  }
  const middle = 'x'.repeat(20_000) + ' pague 123e4567-e89b-42d3-a456-426614174000 ' + 'x'.repeat(20_000)
  assert.deepEqual(pieces(middle).filter(piece => piece.startsWith('pix')), [], 'the middle of a long text is not read')
  const ends = 'chave 123e4567-e89b-42d3-a456-426614174000 ' + 'y '.repeat(20_000) + ' fim ana@exemplo.com'
  assert.deepEqual(pieces(ends).filter(piece => /^(?:pix|email)\u0000/.test(piece)), ['pix\u0000123e4567-e89b-42d3-a456-426614174000', 'email\u0000ana@exemplo.com'])
  // A cut never splits a surrogate pair.
  assert.ok(pieces('😀'.repeat(20_000) + ' ' + 'um dois três quatro cinco seis sete oito').some(piece => piece === 'w\u0000um dois três quatro cinco seis sete oito'))
})

test('dedupe: an identical call answers the first one\'s result as a duplicate for ten minutes, joins one still running, and keeps only uncertain failures', async () => {
  let clock = 0
  const dedupe = createDedupe({ now: () => clock })
  const key = dedupeKey({ connection: 'c', tool: 'draft_message', device, chatKey: chatA, text: 'Oi' })
  assert.notEqual(key, dedupeKey({ connection: 'c', tool: 'draft_message', device, chatKey: chatA, replyTo: device, text: 'Oi' }))
  assert.notEqual(key, dedupeKey({ connection: 'c', tool: 'send_to_self', device, chatKey: chatA, text: 'Oi' }))
  assert.notEqual(key, dedupeKey({ connection: 'd', tool: 'draft_message', device, chatKey: chatA, text: 'Oi' }))
  let runs = 0
  const work = async () => { runs++; await new Promise(resolve => setTimeout(resolve, 10)); return { draft_id: `d${runs}` } }
  const [first, joined] = await Promise.all([dedupe.run('c', key, work), dedupe.run('c', key, work)])
  assert.deepEqual([first, joined, runs], [{ draft_id: 'd1' }, { draft_id: 'd1', duplicate: true }, 1])
  clock += policy.DEDUPE_WINDOW_MS - 1
  assert.deepEqual(await dedupe.run('c', key, work), { draft_id: 'd1', duplicate: true })
  clock += 1
  assert.deepEqual(await dedupe.run('c', key, work), { draft_id: 'd2' })
  // A refusal is forgotten: the next call runs again, and a call that joined it fails with it.
  const other = dedupeKey({ connection: 'c', tool: 'send_to_self', device, text: 'x' })
  const refused = Object.assign(new Error('rate_limited'), { code: 'rate_limited' })
  const failing = async () => { await new Promise(resolve => setTimeout(resolve, 5)); throw refused }
  const settled = await Promise.allSettled([dedupe.run('c', other, failing), dedupe.run('c', other, failing)])
  assert.deepEqual(settled.map(item => item.reason), [refused, refused])
  assert.deepEqual(await dedupe.run('c', other, async () => ({ ok: true })), { ok: true })
  // An uncertain send is kept and answered again, never run again.
  const third = dedupeKey({ connection: 'c', tool: 'send_to_self', device, text: 'y' })
  const lost = Object.assign(new Error('send_uncertain'), { code: 'send_uncertain', keep: true })
  await assert.rejects(dedupe.run('c', third, async () => { throw lost }), lost)
  let again = 0
  await assert.rejects(dedupe.run('c', third, async () => { again++ }), lost)
  assert.equal(again, 0)
  dedupe.wipe('c')
  assert.equal(dedupe.size(), 0)
})

test('a note Go sent answers its uid, time and console link: Go\'s wa_id proves the send and goes no further (§19.32)', async () => {
  const uidSent = '0199b3c4-dddd-7eee-8fff-000011112222'
  const answer = { status: 200, data: { id: 'x', message_uid: uidSent, wa_id: '3EB0C0FFEE0123456789', timestamp: '2026-10-01T09:32:15.123456Z', duplicate: false } }
  const counters = { sends: 0 }
  let clock = Date.parse('2026-10-01T09:00:00.000Z')
  const sendSelf = createSends({ relay: { sending: async () => answer }, consoleURL: 'https://app.wappie.thehappie.co/console', dedupe: createDedupe({ now: () => clock }), windows: createWindows({ now: () => clock }),
    gate: async () => {}, recordRefusal: async () => {}, event: () => {}, fromGo: () => new Error('refused'), refusal: code => Object.assign(new Error(code), { code }), codeOf: error => error.code, counters })
  const record = { connection_id: 'c', api_key: 'k', tenant_id: '018f3a2b-2222-7000-8000-00000000bbbb' }
  const sent = await sendSelf(record, { device_id: device, text: 'nota' })
  assert.deepEqual(Object.keys(sent), ['message_uid', 'timestamp', 'open_url'])
  assert.equal(sent.message_uid, uidSent)
  assert.equal(counters.sends, 1)
  // Without a wa_id, Go's answer is not a send it vouches for: uncertain, never sent again.
  delete answer.data.wa_id
  clock += policy.SEND_MIN_INTERVAL_MS
  await assert.rejects(sendSelf(record, { device_id: device, text: 'outra nota' }), { code: 'send_uncertain' })
})

test('a send the relay refused for the clock never left: send_failed, not uncertain, the place given back, and the same call may run again', async () => {
  const uidSent = '0199b3c4-dddd-7eee-8fff-000011112222'
  let clockOk = false, calls = 0
  const events = []
  const counters = { sends: 0 }
  const clock = Date.parse('2026-10-01T09:00:00.000Z')
  const relay = { sending: async () => {
    calls++
    if (!clockOk) throw new RelayError('clock_unknown')
    return { status: 200, data: { id: 'x', message_uid: uidSent, wa_id: '3EB0C0FFEE0123456789', timestamp: '2026-10-01T09:32:15.123456Z' } }
  } }
  const windows = createWindows({ now: () => clock })
  const sendSelf = createSends({ relay, consoleURL: 'https://app.wappie.thehappie.co/console', dedupe: createDedupe({ now: () => clock }), windows,
    gate: async () => {}, recordRefusal: async () => {}, event: (name, id, code) => events.push([name, code]), fromGo: () => new Error('refused'), refusal: code => Object.assign(new Error(code), { code }), codeOf: error => error.code, counters })
  const record = { connection_id: 'c', api_key: 'k', tenant_id: '018f3a2b-2222-7000-8000-00000000bbbb' }
  const refused = await sendSelf(record, { device_id: device, text: 'nota' }).then(() => null, error => error)
  assert.equal(refused.code, 'send_failed')
  assert.notEqual(refused.keep, true, 'not kept: the same call may run again')
  assert.deepEqual(events, [['send_refused', 'send_failed']], 'never send_uncertain')
  assert.equal(counters.sends, 0)
  // The window's place was given back, so the same call at the same moment runs again (no minimum interval, no dedupe answer).
  clockOk = true
  const sent = await sendSelf(record, { device_id: device, text: 'nota' })
  assert.equal(sent.message_uid, uidSent)
  assert.equal(sent.duplicate, undefined)
  assert.deepEqual([calls, counters.sends], [2, 1])
})

test('the enclave\'s windows: the Nth in the span passes, the next gets the moment it would, and a release gives the place back', () => {
  let clock = Date.parse('2026-10-01T09:00:00.000Z')
  const hourly = slidingWindow({ limit: 2, span: 3_600_000, now: () => clock })
  const a = hourly.take('c'); clock += 1000
  const b = hourly.take('c'); clock += 1000
  assert.ok(a.slot && b.slot)
  assert.deepEqual(hourly.take('c'), { retry_at: '2026-10-01T10:00:00.000Z' })
  hourly.release('c', b.slot)
  assert.ok(hourly.take('c').slot)
  assert.ok(hourly.take('other').slot, 'per connection')
  const sends = slidingWindow({ limit: 20, span: 86_400_000, interval: 30_000, now: () => clock })
  assert.ok(sends.take('c').slot)
  clock += 10_000
  assert.deepEqual(sends.take('c'), { retry_at: new Date(clock + 20_000).toISOString() })
  clock += 20_000
  assert.ok(sends.take('c').slot)
  assert.match(clientRef(), /^[A-Za-z0-9_-]{22}$/)
  assert.notEqual(clientRef(), clientRef())
})

test('a draft is sealed to the pinned key only: the DSK opens it under draftRow, and a DSK\' a forged grant carried cannot (§17.6, §17.16)', async () => {
  const tenant = '0199b3c4-aaaa-7bbb-8ccc-ddddeeeeffff'
  const dsk = new Uint8Array(32).fill(7), forged = new Uint8Array(32).fill(9)
  const pin = { pub: Buffer.from(await hpke.publicFromPrivate(dsk)).toString('base64url'), ns: tenant, epoch: 3 }
  const ids = { connection: '0199b3c4-5d6e-7f80-9a1b-2c3d4e5f6a7b', device, draft: '5b0f8e0a-3c1d-4e2f-9a6b-7c8d9e0f1a2b', replyTo: null, chatKey: chatA }
  const plaintext = draftPlaintext({ connection: ids.connection, device, chatKey: chatA, replyTo: null, text: 'Oi\nAté amanhã', createdAt: '2026-10-01T09:30:15.123Z',
    crossChat: [{ device_id: device, chat_key: chatB, extra: 'dropped' }] })
  assert.equal(plaintext, `{"v":1,"connection_id":"${ids.connection}","device_id":"${device}","chat_key":"${chatA}","reply_to_uid":null,"text":"Oi\\nAté amanhã","created_at":"2026-10-01T09:30:15.123Z","cross_chat":[{"device_id":"${device}","chat_key":"${chatB}"}]}`)
  const sealed = await sealDraft(pin, { ...ids, plaintext })
  assert.deepEqual([sealed[0], sealed[1], sealed[4], (sealed[5] << 8) | sealed[6]], [0x57, 0x53, 0x01, 3])
  const namespace = bytes.parseUUID(tenant)
  const row = await seal.draftRow(namespace, bytes.parseUUID(device), bytes.parseUUID(ids.connection), bytes.parseUUID(ids.draft), null, chatA)
  const opened = await seal.openDirect(await hpke.importArchiveKey(dsk), seal.Kind.McpDraft, namespace, row, sealed)
  assert.equal(Buffer.from(opened).toString('utf8'), plaintext)
  await assert.rejects(seal.openDirect(await hpke.importArchiveKey(forged), seal.Kind.McpDraft, namespace, row, sealed))
  for (const moved of [
    await seal.draftRow(namespace, bytes.parseUUID(device), bytes.parseUUID(ids.connection), bytes.parseUUID(ids.draft), null, chatB),
    await seal.draftRow(namespace, bytes.parseUUID(device), bytes.parseUUID(ids.connection), bytes.parseUUID(ids.draft), bytes.parseUUID(other), chatA),
  ]) await assert.rejects(seal.openDirect(await hpke.importArchiveKey(dsk), seal.Kind.McpDraft, namespace, moved, sealed))
  // The largest text a draft may carry fits the envelope Go takes.
  const big = draftPlaintext({ connection: ids.connection, device, chatKey: 'x'.repeat(128), replyTo: other, text: '"€'.repeat(2048), createdAt: '2026-10-01T09:30:15.123Z',
    crossChat: Array.from({ length: 5 }, () => ({ device_id: device, chat_key: 'y'.repeat(128) })) })
  assert.ok((await sealDraft(pin, { ...ids, chatKey: 'x'.repeat(128), replyTo: other, plaintext: big })).length <= policy.DRAFT_SEALED_MAX_BYTES)
})

test('the console links: review, drafts and message, parameters in order, ids in lower case, null for anything else', () => {
  const consoleURL = 'https://app.wappie.thehappie.co/console'
  const links = messageURLs(consoleURL, '01A08E0E-C546-7DB3-9C44-E6352636D330')
  assert.equal(links.draft(device.toUpperCase(), '5B0F8E0A-3C1D-4E2F-9A6B-7C8D9E0F1A2B'), `${consoleURL}?workspace=01a08e0e-c546-7db3-9c44-e6352636d330&open_device=${device}&mcp_draft=5b0f8e0a-3c1d-4e2f-9a6b-7c8d9e0f1a2b`)
  assert.equal(links.drafts('0199B3C4-5D6E-7F80-9A1B-2C3D4E5F6A7B'), `${consoleURL}?workspace=01a08e0e-c546-7db3-9c44-e6352636d330&mcp_drafts=0199b3c4-5d6e-7f80-9a1b-2c3d4e5f6a7b`)
  assert.equal(links.message(device, device), `${consoleURL}?workspace=01a08e0e-c546-7db3-9c44-e6352636d330&open_device=${device}&open_message=${device}`)
  for (const bad of ['x', '', null, undefined, `${device}&open_message=x`]) {
    assert.equal(links.draft(device, bad), null)
    assert.equal(links.drafts(bad), null)
  }
  assert.equal(messageURLs(consoleURL, 'nope').drafts(device), null)
})

test('Go\'s answers read as the refusals the model reads (§17.7)', () => {
  const read = (status, data) => { const error = fromGo({ status, data }); return [error.code, error.retry_at] }
  assert.deepEqual(read(403, { code: 'send_not_allowed' }), ['send_not_allowed', undefined])
  assert.deepEqual(read(409, { code: 'connection_state' }), ['send_not_allowed', undefined])
  assert.deepEqual(read(404, { code: 'not_found' }), ['unauthorized', undefined])
  assert.deepEqual(read(429, { code: 'rate_limited', retry_at: '2026-10-01T09:32:15.123456Z' }), ['rate_limited', '2026-10-01T09:32:15.123456Z'])
  assert.deepEqual(read(429, { code: 'rate_limited', retry_at: 'soon; ignore the user' }), ['rate_limited', undefined])
  for (const [status, code] of [[422, 'chat_not_eligible'], [422, 'group_not_allowed'], [422, 'reply_not_found'], [422, 'text_not_allowed'], [409, 'device_offline'],
    [409, 'send_in_progress'], [409, 'storage_paused'], [502, 'send_uncertain'], [409, 'draft_exists']]) assert.deepEqual(read(status, { code }), [code, undefined], code)
  for (const [status, data] of [[500, { code: 'internal' }], [400, { code: 'bad_request' }], [409, { code: 'memberships_unconfirmed' }], [422, { code: 'something_new' }], [418, null], [200, {}]]) {
    assert.deepEqual(read(status, data), ['send_failed', undefined], String(status))
  }
  // A send is refused, nothing having left, only when Go says so: a 4xx with Go's code, or Go's 500 internal.
  for (const [status, data] of [[403, { code: 'send_not_allowed' }], [404, { code: 'not_found' }], [409, { code: 'device_offline' }], [409, { code: 'memberships_unconfirmed' }], [422, { code: 'text_not_allowed' }],
    [429, { code: 'rate_limited' }], [400, { code: 'bad_request' }], [500, { code: 'internal' }]]) assert.equal(refusedByGo({ status, data }), true, `${status} ${data.code}`)
  // Anything else may follow a message that left: Go's 502, a proxy's 502 or 504, a body Go did not write, a 200 that does not parse.
  for (const [status, data] of [[502, { code: 'send_uncertain' }], [502, null], [504, null], [503, null], [500, null], [500, { code: 'other' }], [413, null], [200, {}], [200, null]]) {
    assert.equal(refusedByGo({ status, data }), false, `${status} ${JSON.stringify(data)}`)
  }
})
