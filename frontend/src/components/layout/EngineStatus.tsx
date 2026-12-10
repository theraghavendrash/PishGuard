import type { EngineStatus as Status } from '@/lib/records'
import { cn } from '@/lib/cn'

const STATUS: Record<Status, { label: string; detail: string; dot: string }> = {
  unknown: {
    label: 'Engine idle',
    detail: 'Connects on your first analysis.',
    dot: 'bg-muted/50',
  },
  online: {
    label: 'Engine connected',
    detail: 'The analysis service is responding.',
    dot: 'bg-primary',
  },
  offline: {
    label: 'Engine not connected',
    detail: 'No verdicts until the service is linked.',
    dot: 'bg-warning',
  },
  error: {
    label: 'Engine error',
    detail: 'The last request did not complete.',
    dot: 'bg-danger',
  },
}

export function EngineStatusPill({ status }: { status: Status }) {
  const s = STATUS[status]
  return (
    <span className="inline-flex items-center gap-2 rounded-full border border-border bg-card px-3 py-1.5 text-xs font-medium">
      <span aria-hidden="true" className={cn('size-1.5 rounded-full', s.dot)} />
      {s.label}
    </span>
  )
}

export function EngineStatusBlock({ status }: { status: Status }) {
  const s = STATUS[status]
  return (
    <div className="flex flex-col gap-1.5 rounded-md border border-border bg-background px-3.5 py-3">
      <p className="flex items-center gap-2 text-sm font-semibold">
        <span aria-hidden="true" className={cn('size-1.5 rounded-full', s.dot)} />
        {s.label}
      </p>
      <p className="text-xs leading-relaxed text-muted">{s.detail}</p>
    </div>
  )
}
