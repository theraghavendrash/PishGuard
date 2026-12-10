import type { AnalysisReport, EmailSubmission } from './analysis'
import { formatBytes } from './cn'

export type AnalysisOutcome =
  | { status: 'complete'; report: AnalysisReport }
  | { status: 'not-connected' }
  | { status: 'error'; message: string }

/** One submitted message and what the analysis service returned for it. Held in memory for the session only. */
export interface AnalysisRecord {
  id: string
  submittedAt: string
  submission: EmailSubmission
  outcome: AnalysisOutcome
}

export type EngineStatus = 'unknown' | 'online' | 'offline' | 'error'

export function engineStatusFrom(records: AnalysisRecord[]): EngineStatus {
  const latest = records[0]
  if (!latest) return 'unknown'
  if (latest.outcome.status === 'complete') return 'online'
  if (latest.outcome.status === 'not-connected') return 'offline'
  return 'error'
}

function truncate(text: string, max: number) {
  return text.length > max ? `${text.slice(0, max - 1).trimEnd()}…` : text
}

export function describeSubmission(submission: EmailSubmission) {
  if (submission.mode === 'file') {
    return { title: submission.file.name, detail: `.eml upload · ${formatBytes(submission.file.size)}` }
  }
  const firstLine = submission.body.trim().split('\n')[0] ?? ''
  return {
    title: submission.subject || truncate(firstLine, 90) || 'Untitled message',
    detail: submission.sender || 'Sender not provided',
  }
}

const TIME_FORMAT = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' })
const DATE_TIME_FORMAT = new Intl.DateTimeFormat(undefined, {
  day: 'numeric',
  month: 'short',
  hour: 'numeric',
  minute: '2-digit',
})

export function formatSubmittedAt(iso: string) {
  const date = new Date(iso)
  return date.toDateString() === new Date().toDateString()
    ? `Today, ${TIME_FORMAT.format(date)}`
    : DATE_TIME_FORMAT.format(date)
}
