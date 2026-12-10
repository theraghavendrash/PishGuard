import type { ReactNode } from 'react'
import { ChevronRight, FileText, Mail } from 'lucide-react'
import { NeutralBadge, SeverityBadge } from '@/components/ui/SeverityBadge'
import { describeSubmission, formatSubmittedAt, type AnalysisRecord } from '@/lib/records'

const COLUMNS = 'md:grid-cols-[minmax(0,1fr)_9rem_8.5rem_3.5rem_1rem]'

function Outcome({ record }: { record: AnalysisRecord }) {
  if (record.outcome.status === 'complete') return <SeverityBadge severity={record.outcome.report.verdict} />
  if (record.outcome.status === 'not-connected') return <NeutralBadge>Not analyzed</NeutralBadge>
  return <NeutralBadge className="text-danger">Failed</NeutralBadge>
}

interface AnalysisRowsProps {
  records: AnalysisRecord[]
  onOpen: (id: string) => void
  empty: ReactNode
}

export function AnalysisRows({ records, onOpen, empty }: AnalysisRowsProps) {
  if (records.length === 0) {
    return <div className="card flex flex-col items-start gap-4 px-6 py-10 md:px-8">{empty}</div>
  }

  return (
    <div className="card overflow-hidden">
      <div aria-hidden="true" className={`hidden gap-4 border-b border-border px-6 py-3 md:grid ${COLUMNS}`}>
        <span className="label-meta">Message</span>
        <span className="label-meta">Submitted</span>
        <span className="label-meta">Outcome</span>
        <span className="label-meta text-right">Score</span>
        <span />
      </div>
      <ul className="divide-y divide-border">
        {records.map((record) => {
          const { title, detail } = describeSubmission(record.submission)
          const score = record.outcome.status === 'complete' ? Math.round(record.outcome.report.riskScore) : null
          const Icon = record.submission.mode === 'file' ? FileText : Mail
          return (
            <li key={record.id}>
              <button
                type="button"
                onClick={() => onOpen(record.id)}
                className={`group grid w-full grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-2 px-6 py-4 text-left transition-colors hover:bg-background ${COLUMNS}`}
              >
                <span className="flex min-w-0 items-center gap-3.5">
                  <span className="hidden size-9 shrink-0 items-center justify-center rounded-md border border-border text-muted sm:inline-flex">
                    <Icon className="size-4" strokeWidth={1.75} aria-hidden="true" />
                  </span>
                  <span className="flex min-w-0 flex-col">
                    <span className="truncate text-sm font-semibold">{title}</span>
                    <span className="truncate text-sm text-muted">{detail}</span>
                  </span>
                </span>
                <span className="col-start-1 row-start-2 text-xs text-muted md:col-start-auto md:row-start-auto md:text-sm">
                  {formatSubmittedAt(record.submittedAt)}
                </span>
                <span className="col-start-2 row-span-2 row-start-1 justify-self-end md:col-start-auto md:row-span-1 md:row-start-auto md:justify-self-start">
                  <Outcome record={record} />
                </span>
                <span className="hidden text-right font-serif text-2xl leading-none tabular-nums md:block">
                  {score ?? <span className="text-border">—</span>}
                </span>
                <ChevronRight
                  className="hidden size-4 text-muted transition-transform group-hover:translate-x-0.5 md:block"
                  aria-hidden="true"
                />
              </button>
            </li>
          )
        })}
      </ul>
    </div>
  )
}
