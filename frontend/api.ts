import api from '@solovey/component-ui/api'

export type Mode = 'PANEL' | 'HOST_BASELINE' | 'OUTBOUND'
export type Family = 'any' | 'ipv4' | 'ipv6'
export type Depth = 'quick' | 'deep'
export type Target = { name: string; host: string; role: string; port?: number; probes: string[] }
export type Group = { id: string; name: string; description?: string; origin?: { template: string; commit: string }; disabled?: boolean; targets: Target[] }
export type Catalog = { groups: Group[]; templates: Group[]; probes: string[]; revision: string }
export type Transfer = { schema: 'solovey.blockcheck.group/v1'; group: Group }
export type Cell = { target: number; probe: string }
type Socket = { interface?: string; egress?: string; outsidePanel?: boolean; routeSelectionOnly?: boolean }
export type Finding = { code: string; confidence: 'observed' | 'indicative'; alternatives?: string[] }
export type GroupFinding = Finding & { target: number; probes: string[] }
export type Row = Cell & { targetRef: string; status: string; reason?: string; elapsedMs: number; addressFamily?: string; attemptedAddress?: string;
  cdnHost?: string; cdnRef?: string; cdnSource?: string;
  dnsContext?: string; dnsTransport?: string; dnsConfiguredTransport?: string; dnsRcode?: number; answerCount?: number; answerDigest?: string;
  tlsVerified?: boolean; tlsVersion?: string; tlsProfile?: string; httpStatus?: number; httpProtocol?: string; stage?: string; interpretation?: Finding;
  httpResponseStartMs?: number; bodyBytes?: number; bodyReadMs?: number; bodyMaxGapMs?: number; bodyExpected?: number; socket?: Socket; dnsSocket?: Socket }
type Path = { mode: Mode; ref?: string; resolver?: string }
export type Report = { job: { jobId: string; phase: string }; path: Path; groupId: string; groupRevision: string; family: Family;
  pathEvidence?: { host: { id: string }; generation?: string; scope: string; context?: string }; startedAt: string; finishedAt?: string; results: Row[]; findings?: GroupFinding[] }
export type Options = { outbounds: string[]; resolvers: string[]; ingresses?: string[]; unavailable: Partial<Record<Mode, string>>; history?: boolean }
export type TargetSnapshot = Pick<Target, 'name' | 'host' | 'role' | 'port'>
export type HistoryEntry = { report: Report; targets: TargetSnapshot[] }
export type SuiteProgress = { groupsDone: number; totalGroups: number; probesDone: number; totalProbes: number }
export type HistoryRun = { id: string; all: boolean; groupIds: string[]; path: Path; family: Family; depth: Depth; startedAt: string;
  finishedAt: string; phase: string; progress: SuiteProgress; groups: HistoryEntry[]; omitted?: number; hidden?: number }
type HistoryPage = { runs: HistoryRun[]; paged?: boolean; next?: string }
type HistoryQuery = { before?: string; view?: 'all'; groupId?: string }
type SuiteRequest = { groupId?: string; all?: boolean; catalogRevision: string; path: Path; family: Family; cells?: Cell[]; depth?: Depth }
export type SuiteEvent = { kind: 'started' | 'progress' | 'group' | 'finished'; job: {
    operationId: string; phase: string; problem?: { code: string }; cancelSupported: boolean
  }; progress: SuiteProgress;
  group?: { id: string; completed: number; total: number }; rows?: Row[]; findings?: GroupFinding[]; report?: Omit<Report, 'results'>;
  startedAt?: string; finishedAt?: string; historySaved?: boolean }
interface Envelope<T> { success: boolean; msg: string; obj: T }
const base = 'api/components/blockcheck'
const catalogBytes = 128 * 1024

function unwrap<T>({ data }: { data: Envelope<T> }): T {
  if (!data.success) throw new Error(data.msg || 'blockcheck_request_failed')
  return data.obj
}

async function post<T>(path: string, body: object, signal?: AbortSignal): Promise<T> {
  return unwrap(await api.post<Envelope<T>>(`${base}/${path}`, body, { signal, headers: { 'Content-Type': 'application/json' } }))
}

export async function load(signal: AbortSignal) {
  const [catalog, options] = await Promise.all([
    api.get<Envelope<Catalog>>(`${base}/groups`, { signal }), api.get<Envelope<Options>>(`${base}/options`, { signal }),
  ])
  return { catalog: unwrap(catalog), options: unwrap(options) }
}

export const save = (change: object) => post<Catalog>('groups', change)
export const cancelSuite = (operationId: string, signal: AbortSignal) => post<null>('run/cancel', { operationId }, signal)
export const loadHistory = async (signal: AbortSignal, params?: HistoryQuery) =>
  unwrap(await api.get<Envelope<HistoryPage>>(`${base}/history`, { signal, params }))

export async function streamSuite(request: SuiteRequest, signal: AbortSignal, emit: (event: SuiteEvent) => void) {
  const { data, headers } = await api.post<ReadableStream<Uint8Array>>(`${base}/run/stream`, request, {
    adapter: 'fetch', responseType: 'stream', signal, headers: { 'Content-Type': 'application/json' },
  })
  const streaming = String(headers['content-type']).startsWith('application/x-ndjson')
  const reader = data.getReader()
  const decoder = new TextDecoder('utf-8', { fatal: true })
  let pending = '', terminal = false
  try {
    while (!signal.aborted) {
      const { value, done } = await reader.read()
      if (done) { pending += decoder.decode(); break }
      pending += decoder.decode(value, { stream: true })
      if (streaming) {
        const lines = pending.split('\n')
        pending = lines.pop() ?? ''
        for (const line of lines) {
          if (line.length > 64 * 1024 || terminal) throw new Error('blockcheck_stream_interrupted')
          const event = JSON.parse(line) as SuiteEvent
          emit(event)
          terminal = event.kind === 'finished'
        }
      }
      if (pending.length > 64 * 1024) throw new Error('blockcheck_stream_interrupted')
    }
    if (signal.aborted) return
    if (!streaming) unwrap({ data: JSON.parse(pending) as Envelope<never> })
    if (!terminal || pending.length > 0) throw new Error('blockcheck_stream_interrupted')
  } finally {
    await reader.cancel().catch(() => {})
    reader.releaseLock()
  }
}

export const transferSchema = 'solovey.blockcheck.group/v1'
export async function openTransfer(file: File): Promise<Transfer> {
  if (file.size > catalogBytes) throw new Error('blockcheck_invalid_group')
  const data: Transfer = JSON.parse(await file.text())
  if (data?.schema !== transferSchema || typeof data.group?.name !== 'string' || !Array.isArray(data.group.targets) ||
      !data.group.targets.every(row => typeof row?.name === 'string' && typeof row.host === 'string' &&
        typeof row.role === 'string' && Array.isArray(row.probes))) throw new Error('blockcheck_invalid_group')
  return data
}

function shareableFinding({ code, confidence, alternatives }: Finding) {
  return { code, confidence, alternatives }
}

export function redacted(report: Report) {
  const duration = report.finishedAt ? Date.parse(report.finishedAt) - Date.parse(report.startedAt) : NaN
  // Keep diagnostic facts only. Live reports also carry owner references and
  // evidence that is useful in the panel but must not travel with a shared copy.
  return {
    job: { phase: report.job.phase },
    path: { mode: report.path.mode },
    pathEvidence: report.pathEvidence && { scope: report.pathEvidence.scope },
    family: report.family,
    durationMs: Number.isFinite(duration) && duration >= 0 ? duration : undefined,
    results: report.results.map(row => ({
      target: row.target, probe: row.probe, status: row.status, stage: row.stage, reason: row.reason,
      interpretation: row.interpretation && shareableFinding(row.interpretation), elapsedMs: row.elapsedMs,
      addressFamily: row.addressFamily, dnsTransport: row.dnsTransport, dnsConfiguredTransport: row.dnsConfiguredTransport,
      dnsRcode: row.dnsRcode, answerCount: row.answerCount, tlsVerified: row.tlsVerified, tlsVersion: row.tlsVersion,
      tlsProfile: row.tlsProfile, httpStatus: row.httpStatus, httpProtocol: row.httpProtocol,
      httpResponseStartMs: row.httpResponseStartMs, bodyBytes: row.bodyBytes, bodyReadMs: row.bodyReadMs,
      bodyMaxGapMs: row.bodyMaxGapMs, bodyExpected: row.bodyExpected, cdnSource: row.cdnSource,
    })),
    findings: report.findings?.map(finding => ({ target: finding.target, probes: finding.probes, ...shareableFinding(finding) })),
  }
}
