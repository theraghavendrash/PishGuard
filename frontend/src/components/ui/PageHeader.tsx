import type { ReactNode } from 'react'

interface PageHeaderProps {
  eyebrow: string
  title: ReactNode
  description?: ReactNode
  actions?: ReactNode
}

export function PageHeader({ eyebrow, title, description, actions }: PageHeaderProps) {
  return (
    <header className="flex animate-rise flex-col gap-6 border-b border-border pb-10 lg:flex-row lg:items-end lg:justify-between">
      <div className="flex max-w-2xl flex-col gap-4">
        <p className="label-meta">{eyebrow}</p>
        <h1 className="font-serif text-[2.75rem] leading-[1.02] tracking-tight text-balance md:text-6xl">{title}</h1>
        {description ? <p className="max-w-xl text-base leading-relaxed text-pretty text-muted">{description}</p> : null}
      </div>
      {actions ? <div className="flex shrink-0 flex-wrap gap-3">{actions}</div> : null}
    </header>
  )
}

export function SectionTitle({ id, eyebrow, title, action }: { id: string; eyebrow?: string; title: string; action?: ReactNode }) {
  return (
    <div className="flex items-end justify-between gap-4">
      <div className="flex flex-col gap-1.5">
        {eyebrow ? <p className="label-meta">{eyebrow}</p> : null}
        <h2 id={id} className="font-serif text-3xl leading-tight tracking-tight">
          {title}
        </h2>
      </div>
      {action}
    </div>
  )
}
