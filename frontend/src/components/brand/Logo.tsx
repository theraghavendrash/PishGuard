import { cn } from '@/lib/cn'

export function LogoMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" fill="none" aria-hidden="true" className={cn('size-7 text-primary', className)}>
      <path
        d="M16 3.25 26 6.6v8.15c0 6.35-4.2 11.2-10 13.95-5.8-2.75-10-7.6-10-13.95V6.6L16 3.25Z"
        fill="var(--color-mint)"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path d="M9.6 10.1c4.1-2.2 8.7-2.2 12.8 0" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" opacity="0.55" />
      <rect x="10.4" y="13" width="11.2" height="8" rx="1.2" stroke="currentColor" strokeWidth="1.5" />
      <path d="m10.8 13.6 5.2 3.9 5.2-3.9" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
    </svg>
  )
}

export function Logo({ className }: { className?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-2.5', className)}>
      <LogoMark />
      <span className="font-serif text-[1.375rem] leading-none tracking-tight">PishGuard</span>
    </span>
  )
}
