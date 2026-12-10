import { useId, type InputHTMLAttributes, type ReactNode, type TextareaHTMLAttributes } from 'react'
import { cn } from '@/lib/cn'

const CONTROL =
  'w-full rounded-md border bg-background px-3.5 text-[15px] text-foreground placeholder:text-muted/80 transition-[border-color,box-shadow] duration-200 outline-none focus:border-primary focus:ring-3 focus:ring-primary/15 disabled:opacity-60'

interface FieldShellProps {
  label: string
  optional?: boolean
  hint?: ReactNode
  error?: string
  trailing?: ReactNode
  children: (ids: { id: string; describedBy?: string }) => ReactNode
}

function FieldShell({ label, optional, hint, error, trailing, children }: FieldShellProps) {
  const id = useId()
  const hintId = `${id}-hint`
  const errorId = `${id}-error`
  const describedBy = [hint ? hintId : null, error ? errorId : null].filter(Boolean).join(' ') || undefined

  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-baseline justify-between gap-4">
        <label htmlFor={id} className="text-sm font-medium">
          {label}
          {optional ? <span className="ml-1.5 font-normal text-muted">Optional</span> : null}
        </label>
        {trailing}
      </div>
      {children({ id, describedBy })}
      {error ? (
        <p id={errorId} role="alert" className="text-sm text-danger">
          {error}
        </p>
      ) : hint ? (
        <p id={hintId} className="text-sm text-muted">
          {hint}
        </p>
      ) : null}
    </div>
  )
}

interface TextFieldProps extends InputHTMLAttributes<HTMLInputElement> {
  label: string
  optional?: boolean
  hint?: ReactNode
  error?: string
}

export function TextField({ label, optional, hint, error, className, ...props }: TextFieldProps) {
  return (
    <FieldShell label={label} optional={optional} hint={hint} error={error}>
      {({ id, describedBy }) => (
        <input
          id={id}
          aria-describedby={describedBy}
          aria-invalid={Boolean(error)}
          className={cn(CONTROL, 'h-11', error ? 'border-danger/60' : 'border-border', className)}
          {...props}
        />
      )}
    </FieldShell>
  )
}

interface TextAreaFieldProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {
  label: string
  hint?: ReactNode
  error?: string
  trailing?: ReactNode
}

export function TextAreaField({ label, hint, error, trailing, className, ...props }: TextAreaFieldProps) {
  return (
    <FieldShell label={label} hint={hint} error={error} trailing={trailing}>
      {({ id, describedBy }) => (
        <textarea
          id={id}
          aria-describedby={describedBy}
          aria-invalid={Boolean(error)}
          className={cn(CONTROL, 'min-h-64 resize-y py-3 leading-relaxed', error ? 'border-danger/60' : 'border-border', className)}
          {...props}
        />
      )}
    </FieldShell>
  )
}
