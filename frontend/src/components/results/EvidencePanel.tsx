import type { ReactNode } from 'react'
import { ArrowRight, Link2, MessageSquareText, ShieldCheck, UserRoundCheck, type LucideIcon } from 'lucide-react'
import { NeutralBadge, SampleTag, SeverityBadge } from '@/components/ui/SeverityBadge'
import type { AnalysisReport, Finding, Severity } from '@/lib/analysis'
import { cn } from '@/lib/cn'
import { bySeverityDesc, SEVERITY_STYLES, worstSeverity } from '@/lib/severity'

interface GroupProps {
  icon: LucideIcon
  title: string
  description: string
  severity: Severity | null
  hasReport: boolean
  children?: ReactNode
}

function EvidenceGroup({ icon: Icon, title, description, severity, hasReport, children }: GroupProps) {
  return (
    <div className="flex flex-col gap-5 bg-card p-6">
      <div className="flex items-start justify-between gap-4">
        <div className="flex items-center gap-3">
          <span className="inline-flex size-8 shrink-0 items-center justify-center rounded-md bg-mint text-primary">
            <Icon className="size-4" strokeWidth={1.75} aria-hidden="true" />
          </span>
          <h3 className="text-[0.9375rem] font-bold">{title}</h3>
        </div>
        {severity ? <SeverityBadge severity={severity} /> : <NeutralBadge>{hasReport ? 'No data' : 'Awaiting'}</NeutralBadge>}
      </div>
      {hasReport ? (
        children
      ) : (
        <p className="border-t border-dashed border-border pt-4 text-sm leading-relaxed text-muted">{description}</p>
      )}
    </div>
  )
}

function FindingList({ findings, empty }: { findings: Finding[]; empty: string }) {
  if (findings.length === 0) return <p className="text-sm leading-relaxed text-muted">{empty}</p>
  return (
    <ul className="flex flex-col divide-y divide-border">
      {bySeverityDesc(findings).map((finding) => (
        <li key={finding.id} className="flex flex-col gap-1.5 py-3.5 first:pt-0 last:pb-0">
          <p className="flex items-center gap-2 text-sm font-semibold">
            <span aria-hidden="true" className={cn('size-1.5 shrink-0 rounded-full', SEVERITY_STYLES[finding.severity].dot)} />
            {finding.title}
            <span className="sr-only">({SEVERITY_STYLES[finding.severity].label})</span>
          </p>
          <p className="pl-3.5 text-sm leading-relaxed text-muted">{finding.explanation}</p>
          {finding.evidence ? (
            <blockquote className="ml-3.5 border-l-2 border-mint pl-3 font-serif text-base leading-snug italic">
              {finding.evidence}
            </blockquote>
          ) : null}
        </li>
      ))}
    </ul>
  )
}

export function EvidencePanel({ report, sample }: { report: AnalysisReport | null; sample: boolean }) {
  const hasReport = report !== null
  const languageFindings = report?.findings.filter((f) => f.category === 'language' || f.category === 'content') ?? []
  const signalFindings = report?.findings.filter((f) => f.category !== 'language' && f.category !== 'content') ?? []
  const urls = report ? bySeverityDesc(report.urls) : []

  return (
    <section aria-labelledby="evidence-title" className="card overflow-hidden">
      <header className="flex flex-wrap items-end justify-between gap-4 border-b border-border px-6 py-6">
        <div className="flex flex-col gap-1.5">
          <p className="label-meta">Evidence</p>
          <h2 id="evidence-title" className="font-serif text-3xl leading-tight tracking-tight">
            What the message reveals
          </h2>
        </div>
        {sample ? <SampleTag /> : hasReport ? <p className="text-sm text-muted">{report.findings.length + report.urls.length} signals reviewed</p> : null}
      </header>

      <div className="grid gap-px bg-border md:grid-cols-2">
        <EvidenceGroup
          icon={UserRoundCheck}
          title="Sender authenticity"
          description="Compares the display name, From, Reply-To and Return-Path to surface impersonation and spoofing."
          severity={report?.sender?.severity ?? null}
          hasReport={hasReport}
        >
          {report?.sender ? (
            <div className="flex flex-col gap-4">
              <dl className="flex flex-col divide-y divide-border text-sm">
                {[
                  ['From', report.sender.from],
                  ['Reply-To', report.sender.replyTo],
                  ['Return-Path', report.sender.returnPath],
                ]
                  .filter((row): row is [string, string] => Boolean(row[1]))
                  .map(([label, value]) => (
                    <div key={label} className="grid grid-cols-[6.5rem_1fr] gap-3 py-2.5 first:pt-0">
                      <dt className="text-muted">{label}</dt>
                      <dd className="break-all">{value}</dd>
                    </div>
                  ))}
              </dl>
              <p className="text-sm leading-relaxed text-muted">{report.sender.note}</p>
            </div>
          ) : (
            <p className="text-sm leading-relaxed text-muted">Sender details weren&apos;t available in this submission.</p>
          )}
        </EvidenceGroup>

        <EvidenceGroup
          icon={Link2}
          title="Suspicious links"
          description="Checks where every link really leads, flagging lookalike domains and text that hides its destination."
          severity={worstSeverity(urls.map((u) => u.severity))}
          hasReport={hasReport}
        >
          {urls.length === 0 ? (
            <p className="text-sm leading-relaxed text-muted">No links were found in this message.</p>
          ) : (
            <ul className="flex flex-col divide-y divide-border">
              {urls.map((url) => (
                <li key={url.destination} className="flex flex-col gap-2 py-3.5 first:pt-0 last:pb-0">
                  <p className="flex flex-wrap items-center gap-2 text-sm">
                    <span className="font-semibold">&ldquo;{url.displayedText}&rdquo;</span>
                    <ArrowRight className="size-3.5 text-muted" aria-label="leads to" />
                    <span className={cn('font-semibold break-all', SEVERITY_STYLES[url.severity].text)}>{url.domain}</span>
                  </p>
                  <p className="rounded-sm bg-background px-2.5 py-1.5 font-mono text-xs break-all text-muted">{url.destination}</p>
                  <p className="text-sm leading-relaxed text-muted">{url.note}</p>
                </li>
              ))}
            </ul>
          )}
        </EvidenceGroup>

        <EvidenceGroup
          icon={MessageSquareText}
          title="Email language"
          description="Reads for urgency, authority, fear and reward language designed to rush a decision."
          severity={worstSeverity(languageFindings.map((f) => f.severity))}
          hasReport={hasReport}
        >
          <FindingList findings={languageFindings} empty="No manipulative language patterns were reported." />
        </EvidenceGroup>

        <EvidenceGroup
          icon={ShieldCheck}
          title="Security signals"
          description="Technical indicators such as attachment types, link mismatches and header inconsistencies."
          severity={worstSeverity(signalFindings.map((f) => f.severity))}
          hasReport={hasReport}
        >
          <FindingList findings={signalFindings} empty="No additional security signals were reported." />
        </EvidenceGroup>
      </div>
    </section>
  )
}
