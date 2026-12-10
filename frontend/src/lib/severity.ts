import { CircleCheck, OctagonAlert, TriangleAlert, type LucideIcon } from 'lucide-react'
import type { Severity } from './analysis'

interface SeverityStyle {
  label: string
  verdictLabel: string
  icon: LucideIcon
  text: string
  badge: string
  dot: string
}

export const SEVERITY_STYLES: Record<Severity, SeverityStyle> = {
  safe: {
    label: 'Low risk',
    verdictLabel: 'No risk observed',
    icon: CircleCheck,
    text: 'text-primary',
    badge: 'bg-mint text-primary ring-primary/15',
    dot: 'bg-primary',
  },
  suspicious: {
    label: 'Suspicious',
    verdictLabel: 'Proceed with caution',
    icon: TriangleAlert,
    text: 'text-warning',
    badge: 'bg-warning/10 text-warning ring-warning/20',
    dot: 'bg-warning',
  },
  dangerous: {
    label: 'High risk',
    verdictLabel: 'Likely phishing',
    icon: OctagonAlert,
    text: 'text-danger',
    badge: 'bg-danger/10 text-danger ring-danger/20',
    dot: 'bg-danger',
  },
}

const RANK: Record<Severity, number> = { safe: 0, suspicious: 1, dangerous: 2 }

export function worstSeverity(severities: Severity[]): Severity | null {
  return severities.reduce<Severity | null>((worst, s) => (worst === null || RANK[s] > RANK[worst] ? s : worst), null)
}

export function bySeverityDesc<T extends { severity: Severity }>(items: T[]) {
  return [...items].sort((a, b) => RANK[b.severity] - RANK[a.severity])
}
