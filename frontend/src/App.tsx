import { useCallback, useEffect, useState } from 'react'
import { AppShell } from '@/components/layout/AppShell'
import { analyzeEmail, BackendNotConnectedError, type EmailSubmission } from '@/lib/analysis'
import { engineStatusFrom, type AnalysisOutcome, type AnalysisRecord } from '@/lib/records'
import { navigate, useRoute, type Route } from '@/lib/router'
import { AnalyzePage } from '@/pages/AnalyzePage'
import { HistoryPage } from '@/pages/HistoryPage'
import { OverviewPage } from '@/pages/OverviewPage'

const TITLES: Record<Route, string> = {
  overview: 'PishGuard — Think before you trust.',
  analyze: 'Analyze email · PishGuard',
  history: 'History · PishGuard',
}

async function runSubmission(submission: EmailSubmission): Promise<AnalysisOutcome> {
  try {
    return { status: 'complete', report: await analyzeEmail(submission) }
  } catch (error) {
    if (error instanceof BackendNotConnectedError) return { status: 'not-connected' }
    return { status: 'error', message: error instanceof Error ? error.message : 'An unexpected error occurred.' }
  }
}

export function App() {
  const route = useRoute()
  const [records, setRecords] = useState<AnalysisRecord[]>([])
  const [activeId, setActiveId] = useState<string | null>(null)
  const [formKey, setFormKey] = useState(0)

  useEffect(() => {
    document.title = TITLES[route]
  }, [route])

  const analyze = useCallback(async (submission: EmailSubmission, replaceId?: string) => {
    const outcome = await runSubmission(submission)
    const record: AnalysisRecord = {
      id: replaceId ?? crypto.randomUUID(),
      submittedAt: new Date().toISOString(),
      submission,
      outcome,
    }
    setRecords((prev) => [record, ...prev.filter((r) => r.id !== record.id)])
    setActiveId(record.id)
    navigate('analyze')
  }, [])

  const openRecord = useCallback((id: string) => {
    setActiveId(id)
    navigate('analyze')
  }, [])

  const startNew = useCallback(() => {
    setActiveId(null)
    setFormKey((k) => k + 1)
    navigate('analyze')
  }, [])

  const active = records.find((r) => r.id === activeId) ?? null

  return (
    <AppShell route={route} engine={engineStatusFrom(records)} historyCount={records.length} onNewAnalysis={startNew}>
      {route === 'overview' ? (
        <OverviewPage records={records} onOpen={openRecord} />
      ) : route === 'history' ? (
        <HistoryPage records={records} onOpen={openRecord} />
      ) : (
        <AnalyzePage
          formKey={formKey}
          active={active}
          onAnalyze={(submission) => analyze(submission)}
          onRetry={(record) => void analyze(record.submission, record.id)}
        />
      )}
    </AppShell>
  )
}
