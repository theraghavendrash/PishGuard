import { ArrowRight, Link2, MessageSquareText, ScanSearch, ShieldCheck, UserRoundCheck } from 'lucide-react'
import { RiskMeter } from '@/components/results/RiskMeter'
import { AnalysisRows } from '@/components/results/AnalysisRows'
import { Button } from '@/components/ui/Button'
import { PageHeader, SectionTitle } from '@/components/ui/PageHeader'
import { NeutralBadge, SeverityBadge } from '@/components/ui/SeverityBadge'
import { cn } from '@/lib/cn'
import { describeSubmission, formatSubmittedAt, type AnalysisRecord } from '@/lib/records'
import { navigate } from '@/lib/router'
import { SEVERITY_STYLES } from '@/lib/severity'

const DATELINE = new Intl.DateTimeFormat(undefined, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })

const INSPECTED = [
  { icon: UserRoundCheck, label: 'Sender authenticity', detail: 'From, Reply-To and Return-Path consistency' },
  { icon: Link2, label: 'Suspicious links', detail: 'Link text versus its real destination' },
  { icon: MessageSquareText, label: 'Email language', detail: 'Urgency, authority and pressure tactics' },
  { icon: ShieldCheck, label: 'Security signals', detail: 'Attachments, file types and header anomalies' },
]

function LatestAssessment({ record, onOpen }: { record: AnalysisRecord | undefined; onOpen: (id: string) => void }) {
  if (!record) {
    return (
      <div className="flex flex-col gap-7 p-6 md:p-8">
        <div className="flex flex-col gap-2">
          <p className="font-serif text-3xl leading-tight tracking-tight text-balance">Nothing assessed yet this session.</p>
          <p className="max-w-md text-sm leading-relaxed text-muted">
            When you analyze a message, its verdict and risk score land here so you can pick up where you left off.
          </p>
        </div>
        <RiskMeter score={null} />
        <Button onClick={() => navigate('analyze')} className="w-fit">
          <ScanSearch className="size-4" aria-hidden="true" />
          Analyze your first email
        </Button>
      </div>
    )
  }

  const { title, detail } = describeSubmission(record.submission)
  const report = record.outcome.status === 'complete' ? record.outcome.report : null
  const style = report ? SEVERITY_STYLES[report.verdict] : null

  return (
    <div className="flex flex-col gap-7 p-6 md:p-8">
      <div className="flex items-start justify-between gap-6">
        <div className="flex min-w-0 flex-col gap-1">
          <p className="truncate text-sm font-semibold">{title}</p>
          <p className="truncate text-sm text-muted">
            {detail} · {formatSubmittedAt(record.submittedAt)}
          </p>
        </div>
        {report ? <SeverityBadge severity={report.verdict} /> : <NeutralBadge>Not analyzed</NeutralBadge>}
      </div>

      {report && style ? (
        <>
          <div className="flex items-end justify-between gap-6">
            <p className="font-serif text-4xl leading-[1.05] tracking-tight text-balance">{style.verdictLabel}</p>
            <p className={cn('font-serif text-7xl leading-[0.85] tabular-nums', style.text)}>
              {Math.round(report.riskScore)}
            </p>
          </div>
          <RiskMeter score={report.riskScore} />
          <p className="line-clamp-2 text-sm leading-relaxed text-muted">{report.summary}</p>
        </>
      ) : (
        <>
          <p className="font-serif text-3xl leading-tight tracking-tight text-balance">
            {record.outcome.status === 'not-connected'
              ? 'Received, but the analysis engine isn\u2019t connected.'
              : 'The last analysis didn\u2019t complete.'}
          </p>
          <RiskMeter score={null} />
        </>
      )}

      <button
        type="button"
        onClick={() => onOpen(record.id)}
        className="group inline-flex w-fit items-center gap-1.5 text-sm font-semibold text-primary"
      >
        Open full assessment
        <ArrowRight className="size-4 transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
      </button>
    </div>
  )
}

interface OverviewPageProps {
  records: AnalysisRecord[]
  onOpen: (id: string) => void
}

export function OverviewPage({ records, onOpen }: OverviewPageProps) {
  return (
    <div className="flex flex-col gap-12">
      <PageHeader
        eyebrow={DATELINE.format(new Date())}
        title={
          <>
            Read the signals, <em className="text-primary">then</em> decide.
          </>
        }
        description="PishGuard inspects suspicious emails and explains what it finds, so every judgement you make rests on evidence rather than instinct."
        actions={
          <Button size="lg" onClick={() => navigate('analyze')}>
            <ScanSearch className="size-4" aria-hidden="true" />
            Analyze an email
          </Button>
        }
      />

      <div className="grid animate-rise items-start gap-6 [animation-delay:80ms] lg:grid-cols-12">
        <section aria-labelledby="latest-title" className="card lg:col-span-8">
          <header className="flex min-h-14 items-center border-b border-border px-6 md:px-8">
            <h2 id="latest-title" className="label-meta">
              Latest assessment
            </h2>
          </header>
          <LatestAssessment record={records[0]} onOpen={onOpen} />
        </section>

        <section aria-labelledby="inspects-title" className="flex flex-col gap-5 lg:col-span-4 lg:pt-2">
          <h2 id="inspects-title" className="label-meta">
            What every analysis inspects
          </h2>
          <ul className="flex flex-col divide-y divide-border border-y border-border">
            {INSPECTED.map(({ icon: Icon, label, detail }) => (
              <li key={label} className="flex items-start gap-3.5 py-4">
                <Icon className="mt-0.5 size-4 shrink-0 text-primary" strokeWidth={1.75} aria-hidden="true" />
                <div className="flex flex-col gap-0.5">
                  <p className="text-sm font-semibold">{label}</p>
                  <p className="text-sm leading-relaxed text-muted">{detail}</p>
                </div>
              </li>
            ))}
          </ul>
        </section>
      </div>

      <section aria-labelledby="recent-title" className="flex animate-rise flex-col gap-5 [animation-delay:160ms]">
        <SectionTitle
          id="recent-title"
          eyebrow="This session"
          title="Recent analyses"
          action={
            records.length > 5 ? (
              <Button variant="ghost" size="sm" onClick={() => navigate('history')}>
                View all
                <ArrowRight className="size-4" aria-hidden="true" />
              </Button>
            ) : null
          }
        />
        <AnalysisRows
          records={records.slice(0, 5)}
          onOpen={onOpen}
          empty={
            <>
              <p className="font-serif text-2xl leading-tight">No messages checked yet.</p>
              <p className="max-w-md text-sm leading-relaxed text-muted">
                Analyses you run appear here for the rest of this session. Nothing is written to your browser&apos;s storage.
              </p>
            </>
          }
        />
      </section>
    </div>
  )
}
