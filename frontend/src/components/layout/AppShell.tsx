import { useEffect, useState, type ReactNode } from 'react'
import { Menu, Plus, X } from 'lucide-react'
import { LogoMark } from '@/components/brand/Logo'
import { Button } from '@/components/ui/Button'
import type { EngineStatus } from '@/lib/records'
import type { Route } from '@/lib/router'
import { EngineStatusPill } from './EngineStatus'
import { PAGE_LABELS } from './nav'
import { Sidebar } from './Sidebar'

interface AppShellProps {
  route: Route
  engine: EngineStatus
  historyCount: number
  onNewAnalysis: () => void
  children: ReactNode
}

export function AppShell({ route, engine, historyCount, onNewAnalysis, children }: AppShellProps) {
  const [menuOpen, setMenuOpen] = useState(false)

  useEffect(() => {
    if (!menuOpen) return
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setMenuOpen(false)
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [menuOpen])

  return (
    <div className="min-h-dvh md:grid md:grid-cols-[15rem_minmax(0,1fr)]">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-md focus:bg-card focus:px-4 focus:py-2 focus:text-sm"
      >
        Skip to content
      </a>

      <div className="hidden border-r border-border bg-card md:block">
        <aside className="sticky top-0 h-dvh">
          <Sidebar route={route} engine={engine} historyCount={historyCount} className="h-full" />
        </aside>
      </div>

      {menuOpen ? (
        <div className="fixed inset-0 z-40 md:hidden" role="dialog" aria-modal="true" aria-label="Navigation">
          <button
            type="button"
            aria-label="Close navigation"
            className="absolute inset-0 bg-foreground/25"
            onClick={() => setMenuOpen(false)}
          />
          <div className="relative flex h-full w-72 max-w-[85vw] flex-col border-r border-border bg-card shadow-card">
            <button
              type="button"
              onClick={() => setMenuOpen(false)}
              className="absolute top-5 right-4 inline-flex size-9 items-center justify-center rounded-md text-muted hover:bg-background"
              aria-label="Close navigation"
            >
              <X className="size-5" aria-hidden="true" />
            </button>
            <Sidebar
              route={route}
              engine={engine}
              historyCount={historyCount}
              onNavigate={() => setMenuOpen(false)}
              className="flex-1"
            />
          </div>
        </div>
      ) : null}

      <div className="flex min-w-0 flex-col">
        <header className="sticky top-0 z-30 border-b border-border bg-background/95 backdrop-blur-sm">
          <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-5 md:px-10">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => setMenuOpen(true)}
                className="-ml-2 inline-flex size-9 items-center justify-center rounded-md hover:bg-card md:hidden"
                aria-label="Open navigation"
                aria-expanded={menuOpen}
              >
                <Menu className="size-5" aria-hidden="true" />
              </button>
              <LogoMark className="size-6 md:hidden" />
              <p className="flex items-center gap-2 text-sm">
                <span className="hidden text-muted sm:inline">Workspace</span>
                <span className="hidden text-border sm:inline" aria-hidden="true">
                  /
                </span>
                <span className="font-semibold">{PAGE_LABELS[route]}</span>
              </p>
            </div>
            <div className="flex items-center gap-3">
              <span className="hidden sm:inline-flex">
                <EngineStatusPill status={engine} />
              </span>
              <Button size="sm" onClick={onNewAnalysis}>
                <Plus className="size-4" aria-hidden="true" />
                <span>New analysis</span>
              </Button>
            </div>
          </div>
        </header>

        <main id="main" className="flex-1 px-5 pt-10 pb-20 md:px-10 md:pt-14">
          <div className="mx-auto max-w-6xl">{children}</div>
        </main>
      </div>
    </div>
  )
}
