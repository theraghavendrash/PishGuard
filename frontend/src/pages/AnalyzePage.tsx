import { useState } from 'react'
import { AnalysisWorkspace } from '@/components/analyze/AnalysisWorkspace'
import { EvidencePanel } from '@/components/results/EvidencePanel'
import { RiskAssessment } from '@/components/results/RiskAssessment'
import { PageHeader } from '@/components/ui/PageHeader'
import type { EmailSubmission } from '@/lib/analysis'
import type { AnalysisRecord } from '@/lib/records'
import { SAMPLE_REPORT } from '@/lib/sample-report'

interface AnalyzePageProps {
  formKey: number
  active: AnalysisRecord | null
  onAnalyze: (submission: EmailSubmission) => Promise<void>
  onRetry: (record: AnalysisRecord) => void
}

export function AnalyzePage({ formKey, active, onAnalyze, onRetry }: AnalyzePageProps) {
  const resultKey = active?.id ?? 'none'
  const [sampleFor, setSampleFor] = useState<string | null>(null)

  const realReport = active?.outcome.status === 'complete' ? active.outcome.report : null
  const showingSample = !realReport && sampleFor === resultKey
  const report = realReport ?? (showingSample ? SAMPLE_REPORT : null)

  return (
    <div className="flex flex-col gap-10">
      <PageHeader
        eyebrow="Analyze email"
        title="Inspect a message"
        description="Paste a suspicious email or upload the original .eml file. Full headers give the most accurate read on the sender."
      />

      <div className="grid animate-rise items-start gap-6 [animation-delay:80ms] xl:grid-cols-12">
        <AnalysisWorkspace key={formKey} onAnalyze={onAnalyze} className="xl:col-span-7" />
        <RiskAssessment
          record={active}
          report={report}
          sample={showingSample}
          onPreviewSample={() => setSampleFor(resultKey)}
          onExitSample={() => setSampleFor(null)}
          onRetry={onRetry}
          className="xl:sticky xl:top-24 xl:col-span-5"
        />
      </div>

      <div className="animate-rise [animation-delay:160ms]">
        <EvidencePanel report={report} sample={showingSample} />
      </div>
    </div>
  )
}
