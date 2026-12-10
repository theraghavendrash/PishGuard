import { useId, useRef, useState } from 'react'
import { FileText, UploadCloud, X } from 'lucide-react'
import { cn, formatBytes } from '@/lib/cn'

export const MAX_EML_BYTES = 10 * 1024 * 1024

export function validateEmlFile(file: File): string | null {
  if (!file.name.toLowerCase().endsWith('.eml')) return 'Only .eml files are supported.'
  if (file.size === 0) return 'This file is empty.'
  if (file.size > MAX_EML_BYTES) return `This file is ${formatBytes(file.size)}. The limit is ${formatBytes(MAX_EML_BYTES)}.`
  return null
}

interface FileDropzoneProps {
  file: File | null
  error?: string
  disabled?: boolean
  onChange: (file: File | null) => void
}

export function FileDropzone({ file, error, disabled, onChange }: FileDropzoneProps) {
  const inputRef = useRef<HTMLInputElement>(null)
  const [dragging, setDragging] = useState(false)
  const inputId = useId()
  const hintId = useId()
  const errorId = useId()

  function accept(files: FileList | null) {
    const next = files?.[0]
    if (next) onChange(next)
  }

  if (file) {
    return (
      <div className="flex flex-col gap-2">
        <div
          className={cn(
            'flex items-center gap-4 rounded-md border bg-background px-4 py-4',
            error ? 'border-danger/60' : 'border-border',
          )}
        >
          <span className="inline-flex size-10 shrink-0 items-center justify-center rounded-md bg-primary/10 text-primary">
            <FileText className="size-5" aria-hidden="true" />
          </span>
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm font-medium">{file.name}</p>
            <p className="text-sm text-muted">{formatBytes(file.size)}</p>
          </div>
          <button
            type="button"
            disabled={disabled}
            onClick={() => {
              onChange(null)
              if (inputRef.current) inputRef.current.value = ''
            }}
            className="inline-flex size-9 items-center justify-center rounded-md text-muted transition-colors hover:bg-foreground/5 hover:text-foreground disabled:opacity-50"
          >
            <X className="size-4" aria-hidden="true" />
            <span className="sr-only">Remove {file.name}</span>
          </button>
        </div>
        {error ? (
          <p role="alert" className="text-sm text-danger">
            {error}
          </p>
        ) : null}
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-2">
      <label
        htmlFor={inputId}
        onDragOver={(e) => {
          e.preventDefault()
          if (!disabled) setDragging(true)
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault()
          setDragging(false)
          if (!disabled) accept(e.dataTransfer.files)
        }}
        className={cn(
          'group flex min-h-64 cursor-pointer flex-col items-center justify-center gap-4 rounded-md border border-dashed px-6 py-10 text-center transition-colors duration-200 has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-primary',
          dragging ? 'border-primary bg-primary/[0.06]' : 'border-foreground/20 bg-background hover:border-foreground/40',
          error && !dragging && 'border-danger/60',
        )}
      >
        <span
          className={cn(
            'inline-flex size-12 items-center justify-center rounded-md border border-border bg-card text-primary transition-transform duration-200',
            dragging && '-translate-y-1',
          )}
        >
          <UploadCloud className="size-5" aria-hidden="true" />
        </span>
        <span className="flex flex-col gap-1">
          <span className="text-base font-medium">
            {dragging ? 'Release to add the file' : 'Drop an .eml file here, or browse'}
          </span>
          <span id={hintId} className="text-sm text-muted">
            .eml only · up to {formatBytes(MAX_EML_BYTES)} · headers are kept for sender analysis
          </span>
        </span>
        <input
          ref={inputRef}
          id={inputId}
          type="file"
          accept=".eml,message/rfc822"
          disabled={disabled}
          className="sr-only"
          aria-describedby={error ? `${hintId} ${errorId}` : hintId}
          aria-invalid={Boolean(error)}
          onChange={(e) => accept(e.target.files)}
        />
      </label>
      {error ? (
        <p id={errorId} role="alert" className="text-sm text-danger">
          {error}
        </p>
      ) : null}
    </div>
  )
}
