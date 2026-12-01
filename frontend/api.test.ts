import { describe, expect, it, vi } from 'vitest'
import { redacted, type Report } from './api'

vi.mock('@solovey/component-ui/api', () => ({ default: {} }))

describe('redacted diagnostic copy', () => {
  it('keeps connection facts without identifiers, address details or extra wire fields', () => {
    const finding = { code: 'tls_interrupted', confidence: 'indicative' as const, alternatives: ['peer_error'], raw: 'private-finding' }
    const row = {
      target: 0, targetRef: 'private-target', probe: 'https', status: 'http_response', elapsedMs: 4,
      stage: 'http', httpStatus: 204, tlsVerified: true, answerCount: 2, dnsTransport: 'udp', bodyBytes: 16,
      interpretation: finding, attemptedAddress: '192.0.2.5', cdnHost: 'private-cdn',
      dnsContext: 'private-dns-context', answerDigest: 'private-answer-set',
      socket: { interface: 'private-interface' }, dnsSocket: { egress: 'private-egress' },
      evidence: { ref: 'private-health-evidence' }, extra: 'private-future-row-field',
    }
    const report: Report & { raw: string } = {
      job: { jobId: 'private-job', phase: 'SUCCEEDED' }, path: { mode: 'OUTBOUND', ref: 'private-outbound', resolver: 'private-resolver' },
      groupId: 'private-group', groupRevision: 'private-revision', family: 'ipv4',
      pathEvidence: { host: { id: 'private-host' }, scope: 'core-socket', generation: 'private-generation', context: 'private-context' },
      startedAt: '2026-12-01T01:00:00Z', finishedAt: '2026-12-01T01:00:01Z', results: [row],
      findings: [{ ...finding, target: 0, probes: ['https'] }], raw: 'private-future-report-field',
    }
    const copy = JSON.stringify(redacted(report))
    expect(copy).not.toMatch(/private-|192\.0\.2\.5|2026-12-01/)
    expect(JSON.parse(copy)).toMatchObject({
      job: { phase: 'SUCCEEDED' }, path: { mode: 'OUTBOUND' }, pathEvidence: { scope: 'core-socket' }, family: 'ipv4',
      durationMs: 1000,
      results: [{ target: 0, probe: 'https', stage: 'http', status: 'http_response', elapsedMs: 4,
        httpStatus: 204, tlsVerified: true, answerCount: 2, dnsTransport: 'udp', bodyBytes: 16,
        interpretation: { code: 'tls_interrupted', confidence: 'indicative', alternatives: ['peer_error'] } }],
      findings: [{ target: 0, probes: ['https'], code: 'tls_interrupted' }],
    })
    expect(report.results[0]).toBe(row)
    expect(report.pathEvidence?.host.id).toBe('private-host')
  })
})
