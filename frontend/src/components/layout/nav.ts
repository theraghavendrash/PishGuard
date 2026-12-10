import { History, LayoutDashboard, ScanSearch, type LucideIcon } from 'lucide-react'
import type { Route } from '@/lib/router'

export const NAV_ITEMS: { route: Route; label: string; icon: LucideIcon }[] = [
  { route: 'overview', label: 'Overview', icon: LayoutDashboard },
  { route: 'analyze', label: 'Analyze Email', icon: ScanSearch },
  { route: 'history', label: 'History', icon: History },
]

export const PAGE_LABELS: Record<Route, string> = {
  overview: 'Overview',
  analyze: 'Analyze Email',
  history: 'History',
}
