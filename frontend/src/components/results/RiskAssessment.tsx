import type { ReactNode } from 'react'
import { AlertCircle, Eye, PlugZap, RotateCcw, X } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { SampleTag } from '@/components/ui/SeverityBadge'
import type { AnalysisReport } from '@/lib/analysis'
import { cn } from '@/lib/cn'
import { describeSubmission, formatSubmittedAt, type AnalysisRecord } from '@/lib/records'
import { SEVERITY_STYLES } from '@/lib/severity'
import { RiskMeter } from './RiskMeter'

interface RiskAssessmentProps {
  record: AnalysisRecord | null
  report: AnalysisReport | null
  sample: boolean
  onPreviewSample: () => void
  onExitSample: () => void
  onRetry: (record: AnalysisRecord) => void
  className?: string
}

function Frame({ meta, children, className }: { meta?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section aria-labelledby="risk-title" className={cn('card flex flex-col', className)}>
      <header className="flex min-h-14 items-center justify-between gap-3 border-b border-border px-6 py-3">
        <h2 id="risk-title" className="label-meta">
          Risk assessment
        </h2>
        {meta}
      </header>
      {children}
    </section>
  )
}

function Verdict({ report, sample, onExitSample }: { report: AnalysisReport; sample: boolean; onExitSample: () => void }) {
  const style = SEVERITY_STYLES[report.verdict]
  const Icon = style.icon
  return (
    <Frame
      meta={
        sample ? (
          <div className="flex items-center gap-2">
            <SampleTag />
            <button
              type="button"
              onClick={onExitSample}
              className="inline-flex size-7 items-center justify-center rounded-md text-muted hover:bg-background hover:text-foreground"
              aria-label="Exit sample preview"
            >
              <X className="size-4" aria-hidden="true" />
            </button>
          </div>
        ) : (
          <time dateTime={report.analyzedAt} className="text-xs text-muted">
            {formatSubmittedAt(report.analyzedAt)}
          </time>
        )
      }
    >
      <div className="flex flex-col gap-7 px-6 pt-7 pb-6">
        <div className="flex items-end justify-between gap-6">
          <div className="flex min-w-0 flex-col gap-2">
            <p className={cn('inline-flex items-center gap-1.5 text-sm font-semibold', style.text)}>
              <Icon className="size-4" aria-hidden="true" />
              {style.label}
            </p>
            <p className="font-serif text-4xl leading-[1.05] tracking-tight text-balance">{style.verdictLabel}</p>
          </div>
          <p className="flex shrink-0 flex-col items-end">
            <span className={cn('font-serif text-7xl leading-[0.85] tabular-nums', style.text)}>
              {Math.round(report.riskScore)}
            </span>
            <span className="mt-2 text-xs text-muted">of 100</span>
          </p>
        </div>
        <RiskMeter score={report.riskScore} />
        <p className="text-[0.9375rem] leading-relaxed text-pretty">{report.summary}</p>
      </div>

      {report.recommendations.length > 0 ? (
        <div className="flex flex-col gap-3.5 border-t border-border bg-background/60 px-6 py-5">
          <h3 className="label-meta">Recommended next steps</h3>
          <ol className="flex flex-col gap-2.5">
            {report.recommendations.map((item, i) => (
              <li key={item} className="flex gap-3 text-sm leading-relaxed">
                <span className="mt-px font-serif text-base leading-5 text-primary tabular-nums">{i + 1}.</span>
                {item}
              </li>
            ))}
          </ol>
        </div>
      ) : null}
    </Frame>
  )
}

function StateBody({
  icon,
  tone,
  title,
  children,
}: {
  icon: ReactNode
  tone: 'neutral' | 'warning' | 'danger'
  title: string
  children: ReactNode
}) {
  return (
    <div className="flex flex-col gap-6 px-6 pt-7 pb-6">
      <span
        className={cn(
          'inline-flex size-10 items-center justify-center rounded-md',
          tone === 'neutral' && 'bg-mint text-primary',
          tone === 'warning' && 'bg-warning/10 text-warning',
          tone === 'danger' && 'bg-danger/10 text-danger',
        )}
      >
        {icon}
      </span>
      <div className="flex flex-col gap-2">
        <p className="font-serif text-3xl leading-tight tracking-tight text-balance">{title}</p>
        {children}
      </div>
    </div>
  )
}

function ReceivedSummary({ record }: { record: AnalysisRecord }) {
  const { title, detail } = describeSubmission(record.submission)
  return (
    <dl className="mx-6 mb-6 divide-y divide-border rounded-md border border-border text-sm">
      <div className="grid grid-cols-[5.5rem_1fr] gap-3 px-4 py-2.5">
        <dt className="text-muted">Message</dt>
        <dd className="truncate font-medium">{title}</dd>
      </div>
      <div className="grid grid-cols-[5.5rem_1fr] gap-3 px-4 py-2.5">
        <dt className="text-muted">{record.submission.mode === 'file' ? 'Source' : 'Sender'}</dt>
        <dd className="truncate">{detail}</dd>
      </div>
    </dl>
  )
}

export function RiskAssessment({ record, report, sample, onPreviewSample, onExitSample, onRetry, className }: RiskAssessmentProps) {
  if (report) return <div className={className}><Verdict report={report} sample={sample} onExitSample={onExitSample} /></div>

  const previewButton = (
    <Button variant="secondary" size="sm" onClick={onPreviewSample} className="w-fit">
      <Eye className="size-4" aria-hidden="true" />
      Preview layout with sample data
    </Button>
  )

  if (record?.outcome.status === 'not-connected') {
    return (
      <Frame className={className}>
        <StateBody icon={<PlugZap className="size-5" aria-hidden="true" />} tone="warning" title="The analysis engine isn't connected yet.">
          <p className="text-sm leading-relaxed text-muted">
            Your message passed validation, but no verdict was produced. PishGuard only shows a risk score returned by the
            FastAPI service — it never guesses.
          </p>
        </StateBody>
        <ReceivedSummary record={record} />
        <div className="border-t border-border px-6 py-4">{previewButton}</div>
      </Frame>
    )
  }

  if (record?.outcome.status === 'error') {
    return (
      <Frame className={className}>
        <StateBody icon={<AlertCircle className="size-5" aria-hidden="true" />} tone="danger" title="The analysis didn't complete.">
          <p className="text-sm leading-relaxed text-muted">{record.outcome.message}</p>
        </StateBody>
        <ReceivedSummary record={record} />
        <div className="border-t border-border px-6 py-4">
          <Button size="sm" onClick={() => onRetry(record)}>
            <RotateCcw className="size-4" aria-hidden="true" />
            Try again
          </Button>
        </div>
      </Frame>
    )
  }

  return (
    <Frame className={className}>
      <div className="flex flex-col gap-7 px-6 pt-7 pb-6">
        <div className="flex items-end justify-between gap-6">
          <p className="max-w-[16rem] font-serif text-3xl leading-tight tracking-tight text-balance">
            Awaiting a message to assess.
          </p>
          <span className="font-serif text-7xl leading-[0.85] text-border" aria-hidden="true">
            —
          </span>
        </div>
        <RiskMeter score={null} />
        <p className="text-sm leading-relaxed text-muted">
          Submit an email and the verdict, a 0–100 risk score and recommended next steps will appear here once the
          analysis service responds.
        </p>
      </div>
      <div className="border-t border-border px-6 py-4">{previewButton}</div>
    </Frame>
  )
}
