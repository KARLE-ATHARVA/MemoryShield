import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readFileSync } from 'node:fs'
import { caseStatus, approvalStatus } from '../src/status.ts'
import { inspectGeneration, inspectRetrieval } from '../src/api.ts'
const record = JSON.parse(
  readFileSync(new URL('../src/case.json', import.meta.url)),
)
test('export links replay, verification and atomic activation', () =>
  assert.equal(caseStatus(record), 'Committed'))
for (const [field, value, message] of [
  ['workspace', '', 'Missing workspace or recovery job'],
  ['job', '', 'Missing workspace or recovery job'],
  [
    'tasks',
    record.tasks.filter((t) => t.kind === 'benign'),
    'Incomplete replay evidence',
  ],
  [
    'runs',
    record.runs.filter((r) => r.decision === 'failed'),
    'Independent verification unavailable',
  ],
  ['events', [], 'No committed activation'],
])
  test('incomplete ' + field, () =>
    assert.equal(caseStatus({ ...record, [field]: value }), message),
  )
test('revocation and expiry remain visible after historical activation', () => {
  assert.match(approvalStatus(true, '2026-01-01'), /Revoked/)
  assert.match(
    approvalStatus(false, '2026-01-01', Date.UTC(2026, 5, 1)),
    /Expired/,
  )
})
test('generation read is workspace scoped and uncached', async (t) => {
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.equal(
      url,
      '/api/memory/workspaces/demo%20workspace/generations/active',
    )
    assert.equal(options.cache, 'no-store')
    assert.equal(options.headers.Authorization, 'Bearer test')
    return Response.json({
      workspace_key: 'demo workspace',
      revision: 0,
      generation_id: null,
    })
  })
  assert.match(
    await inspectGeneration('demo workspace', 'test'),
    /No active generation/,
  )
})
test('malformed and cross-workspace responses are rejected', async (t) => {
  t.mock.method(globalThis, 'fetch', async () =>
    Response.json({
      workspace_key: 'someone-else',
      retrieval_event_id: 'r',
      retrieved_version_ids: [],
    }),
  )
  await assert.rejects(inspectGeneration('a', 'test'), /Invalid workspace/)
  await assert.rejects(inspectRetrieval('a', 'test', 'r'), /Invalid retrieval/)
})
test('service failure stays visible', async (t) => {
  t.mock.method(
    globalThis,
    'fetch',
    async () => new Response(null, { status: 503 }),
  )
  await assert.rejects(inspectGeneration('demo', 'test'), /503/)
})
