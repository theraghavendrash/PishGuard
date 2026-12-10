import type { ReactNode } from 'react'
import type { Severity } from '@/lib/analysis'
import { cn } from '@/lib/cn'
import { SEVERITY_STYLES } from '@/lib/severity'

const PILL = 'inline-flex shrink-0 items-center gap-1.5 rounded-sm px-2 py-1 text-xs font-semibold ring-1 ring-inset'

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  const style = SEVERITY_STYLES[severity]
  return (
    <span className={cn(PILL, style.badge, className)}>
      <span aria-hidden="true" className={cn('size-1.5 rounded-full', style.dot)} />
      {style.label}
    </span>
  )
}

export function NeutralBadge({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cn(PILL, 'bg-background text-muted ring-border', className)}>{children}</span>
}

export function SampleTag() {
  return (
    <span className="rounded-sm border border-dashed border-warning/50 px-2 py-0.5 text-[0.6875rem] font-semibold tracking-[0.12em] text-warning uppercase">
      Sample data
    </span>
  )
}
