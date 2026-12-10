import { cn } from '@/lib/cn'

const ZONES = [
  { label: 'Low', range: '0–39', fr: '39fr', className: 'bg-primary' },
  { label: 'Caution', range: '40–69', fr: '30fr', className: 'bg-warning' },
  { label: 'High', range: '70–100', fr: '31fr', className: 'bg-danger' },
]

const COLUMNS = 'grid-cols-[39fr_30fr_31fr]'

/** Renders a risk score on the fixed scale. Pass `null` to show the empty scale with no marker. */
export function RiskMeter({ score }: { score: number | null }) {
  const clamped = score === null ? null : Math.max(0, Math.min(100, Math.round(score)))
  return (
    <div className="flex flex-col gap-2.5">
      <div
        className="relative py-1.5"
        {...(clamped === null
          ? { 'aria-hidden': true }
          : { role: 'meter', 'aria-label': 'Risk score', 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': clamped })}
      >
        <div className={cn('grid h-1.5 gap-1', COLUMNS)}>
          {ZONES.map((zone) => (
            <span
              key={zone.label}
              className={cn('rounded-full', clamped === null ? 'bg-border' : cn(zone.className, 'opacity-80'))}
            />
          ))}
        </div>
        {clamped !== null ? (
          <span
            aria-hidden="true"
            className="absolute top-0 h-4.5 w-1 -translate-x-1/2 rounded-full bg-foreground ring-3 ring-card transition-[left] duration-700"
            style={{ left: `${clamped}%` }}
          />
        ) : null}
      </div>
      <div className={cn('grid text-xs text-muted', COLUMNS)}>
        {ZONES.map((zone) => (
          <span key={zone.label} className="flex gap-1.5">
            <span className="font-semibold text-foreground/80">{zone.label}</span>
            <span className="hidden tabular-nums sm:inline">{zone.range}</span>
          </span>
        ))}
      </div>
    </div>
  )
}
