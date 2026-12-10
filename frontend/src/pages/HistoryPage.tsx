import { ScanSearch } from 'lucide-react'
import { AnalysisRows } from '@/components/results/AnalysisRows'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/PageHeader'
import type { AnalysisRecord } from '@/lib/records'
import { navigate } from '@/lib/router'

export function HistoryPage({ records, onOpen }: { records: AnalysisRecord[]; onOpen: (id: string) => void }) {
  return (
    <div className="flex flex-col gap-10">
      <PageHeader
        eyebrow="History"
        title="Every message you've checked"
        description="Kept in memory for this session only and cleared when you close the tab. Open any entry to review its assessment and evidence."
      />
      <div className="animate-rise [animation-delay:80ms]">
        <AnalysisRows
          records={records}
          onOpen={onOpen}
          empty={
            <>
              <p className="font-serif text-2xl leading-tight">Your history is empty.</p>
              <p className="max-w-md text-sm leading-relaxed text-muted">
                Each analysis you run is listed here with its outcome and risk score.
              </p>
              <Button onClick={() => navigate('analyze')}>
                <ScanSearch className="size-4" aria-hidden="true" />
                Analyze an email
              </Button>
            </>
          }
        />
      </div>
    </div>
  )
}
