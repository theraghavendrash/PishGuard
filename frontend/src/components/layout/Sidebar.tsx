import { Logo } from '@/components/brand/Logo'
import { cn } from '@/lib/cn'
import type { EngineStatus } from '@/lib/records'
import { navigate, ROUTE_PATHS, type Route } from '@/lib/router'
import { EngineStatusBlock } from './EngineStatus'
import { NAV_ITEMS } from './nav'

interface SidebarProps {
  route: Route
  engine: EngineStatus
  historyCount: number
  onNavigate?: () => void
  className?: string
}

export function Sidebar({ route, engine, historyCount, onNavigate, className }: SidebarProps) {
  return (
    <div className={cn('flex flex-col gap-10 bg-card px-4 py-6', className)}>
      <a
        href="/"
        onClick={(e) => {
          e.preventDefault()
          navigate('overview')
          onNavigate?.()
        }}
        className="w-fit rounded-md px-2"
        aria-label="PishGuard overview"
      >
        <Logo />
      </a>

      <nav aria-label="Primary" className="flex flex-col gap-2">
        <p className="label-meta px-3">Workspace</p>
        <ul className="flex flex-col gap-0.5">
          {NAV_ITEMS.map(({ route: target, label, icon: Icon }) => {
            const active = target === route
            return (
              <li key={target}>
                <a
                  href={ROUTE_PATHS[target]}
                  aria-current={active ? 'page' : undefined}
                  onClick={(e) => {
                    e.preventDefault()
                    navigate(target)
                    onNavigate?.()
                  }}
                  className={cn(
                    'flex items-center gap-3 rounded-md px-3 py-2.5 text-sm font-medium transition-colors',
                    active ? 'bg-mint text-primary' : 'text-muted hover:bg-background hover:text-foreground',
                  )}
                >
                  <Icon className="size-4.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
                  <span className="flex-1">{label}</span>
                  {target === 'history' && historyCount > 0 ? (
                    <span className="text-xs tabular-nums text-muted">{historyCount}</span>
                  ) : null}
                </a>
              </li>
            )
          })}
        </ul>
      </nav>

      <div className="mt-auto flex flex-col gap-4">
        <EngineStatusBlock status={engine} />
        <p className="px-1 text-xs leading-relaxed text-muted">
          Messages are held in memory for this session only and are never opened or followed.
        </p>
      </div>
    </div>
  )
}
