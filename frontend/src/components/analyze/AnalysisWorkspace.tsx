import { useState, type FormEvent } from 'react'
import { ClipboardType, FileUp, Loader2, Lock, ScanSearch } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { TextAreaField, TextField } from '@/components/ui/Field'
import type { EmailSubmission } from '@/lib/analysis'
import { cn } from '@/lib/cn'
import { FileDropzone, validateEmlFile } from './FileDropzone'

type Mode = 'text' | 'file'

const MIN_BODY = 20
const MAX_BODY = 100_000

interface Errors {
  sender?: string
  body?: string
  file?: string
}

const EMAIL_IN_SENDER = /[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+/

function validate(mode: Mode, sender: string, body: string, file: File | null): Errors {
  const errors: Errors = {}
  if (mode === 'text') {
    const trimmed = body.trim()
    if (!trimmed) errors.body = 'Paste the message body to analyze.'
    else if (trimmed.length < MIN_BODY) errors.body = `Add a little more of the message — at least ${MIN_BODY} characters.`
    else if (body.length > MAX_BODY) errors.body = `The message is too long. Keep it under ${MAX_BODY.toLocaleString()} characters.`
    if (sender.trim() && !EMAIL_IN_SENDER.test(sender)) errors.sender = 'Include the full sender address, e.g. name@example.com.'
  } else {
    if (!file) errors.file = 'Choose an .eml file to analyze.'
    else {
      const fileError = validateEmlFile(file)
      if (fileError) errors.file = fileError
    }
  }
  return errors
}

const TABS: { mode: Mode; label: string; icon: typeof ClipboardType }[] = [
  { mode: 'text', label: 'Paste message', icon: ClipboardType },
  { mode: 'file', label: 'Upload .eml', icon: FileUp },
]


interface AnalysisWorkspaceProps {
  onAnalyze: (submission: EmailSubmission) => Promise<void>
  className?: string
}

export function AnalysisWorkspace({ onAnalyze, className }: AnalysisWorkspaceProps) {
  const [mode, setMode] = useState<Mode>('text')
  const [sender, setSender] = useState('')
  const [subject, setSubject] = useState('')
  const [body, setBody] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [errors, setErrors] = useState<Errors>({})
  const [attempted, setAttempted] = useState(false)
  const [submitting, setSubmitting] = useState(false)

  function revalidate(next: { sender?: string; body?: string; file?: File | null; mode?: Mode }) {
    if (!attempted) return
    setErrors(validate(next.mode ?? mode, next.sender ?? sender, next.body ?? body, next.file !== undefined ? next.file : file))
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault()
    setAttempted(true)
    const nextErrors = validate(mode, sender, body, file)
    setErrors(nextErrors)
    if (Object.keys(nextErrors).length > 0) return

    const submission: EmailSubmission =
      mode === 'text' ? { mode, sender: sender.trim(), subject: subject.trim(), body } : { mode, file: file! }

    setSubmitting(true)
    try {
      await onAnalyze(submission)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <form
      onSubmit={handleSubmit}
      noValidate
      aria-busy={submitting}
      aria-label="Email to analyze"
      className={cn('card flex flex-col overflow-hidden', className)}
    >
      <div role="tablist" aria-label="Input method" className="flex border-b border-border px-3">
        {TABS.map((tab) => {
          const active = tab.mode === mode
          const Icon = tab.icon
          return (
            <button
              key={tab.mode}
              type="button"
              role="tab"
              id={`tab-${tab.mode}`}
              aria-selected={active}
              aria-controls={`panel-${tab.mode}`}
              disabled={submitting}
              onClick={() => {
                setMode(tab.mode)
                revalidate({ mode: tab.mode })
              }}
              className={cn(
                'relative inline-flex items-center gap-2 px-4 py-4 text-sm font-medium transition-colors',
                active ? 'text-foreground' : 'text-muted hover:text-foreground',
              )}
            >
              <Icon className="size-4" aria-hidden="true" />
              {tab.label}
              <span
                aria-hidden="true"
                className={cn(
                  'absolute inset-x-3 -bottom-px h-0.5 rounded-full bg-primary transition-opacity',
                  active ? 'opacity-100' : 'opacity-0',
                )}
              />
            </button>
          )
        })}
      </div>

      <div
        role="tabpanel"
        id={`panel-${mode}`}
        aria-labelledby={`tab-${mode}`}
        className="flex flex-col gap-6 p-5 md:p-7"
      >
        {mode === 'text' ? (
          <>
            <div className="grid gap-6 md:grid-cols-2">
              <TextField
                label="Sender"
                optional
                placeholder="Payroll <payroll@example.com>"
                autoComplete="off"
                spellCheck={false}
                value={sender}
                error={errors.sender}
                disabled={submitting}
                onChange={(e) => {
                  setSender(e.target.value)
                  revalidate({ sender: e.target.value })
                }}
              />
              <TextField
                label="Subject"
                optional
                placeholder="Action required: confirm your account"
                autoComplete="off"
                value={subject}
                disabled={submitting}
                onChange={(e) => setSubject(e.target.value)}
              />
            </div>
            <TextAreaField
              label="Message body"
              placeholder="Paste the full message, including any links exactly as they appear."
              value={body}
              error={errors.body}
              hint="Include links as written. Raw headers can be pasted at the top."
              disabled={submitting}
              maxLength={MAX_BODY + 1}
              trailing={
                <span className="text-xs text-muted tabular-nums" aria-live="polite">
                  {body.length.toLocaleString()} characters
                </span>
              }
              onChange={(e) => {
                setBody(e.target.value)
                revalidate({ body: e.target.value })
              }}
            />
          </>
        ) : (
          <FileDropzone
            file={file}
            error={errors.file}
            disabled={submitting}
            onChange={(next) => {
              setFile(next)
              if (next) {
                setAttempted(true)
                setErrors(validate('file', sender, body, next))
              } else revalidate({ file: next })
            }}
          />
        )}
      </div>

      <div className="mt-auto flex flex-col gap-4 border-t border-border bg-background/60 px-5 py-4 sm:flex-row sm:items-center sm:justify-between md:px-7">
        <p className="flex items-center gap-2 text-sm text-muted">
          <Lock className="size-4 shrink-0" aria-hidden="true" />
          Sent only to your PishGuard analysis service.
        </p>
        <Button type="submit" size="lg" disabled={submitting} className="sm:min-w-40">
          {submitting ? (
            <>
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
              Analyzing…
            </>
          ) : (
            <>
              <ScanSearch className="size-4" aria-hidden="true" />
              Analyze email
            </>
          )}
        </Button>
      </div>
      <p className="sr-only" aria-live="polite">
        {submitting ? 'Analyzing message, please wait.' : ''}
      </p>
    </form>
  )
}
