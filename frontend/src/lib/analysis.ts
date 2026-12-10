
export type Severity = 'safe' | 'suspicious' | 'dangerous'

export type FindingCategory = 'content' | 'sender' | 'url' | 'attachment' | 'language'

export interface Finding {
  id: string
  category: FindingCategory
  severity: Severity
  title: string
  explanation: string
  evidence?: string
}

export interface SenderAnalysis {
  from: string
  replyTo?: string
  returnPath?: string
  severity: Severity
  note: string
}

export interface UrlFinding {
  displayedText: string
  destination: string
  domain: string
  severity: Severity
  note: string
}

export interface AnalysisReport {
  verdict: Severity
  riskScore: number
  summary: string
  sender?: SenderAnalysis
  urls: UrlFinding[]
  findings: Finding[]
  recommendations: string[]
  analyzedAt: string
}

export type EmailSubmission =
  | { mode: 'text'; sender: string; subject: string; body: string }
  | { mode: 'file'; file: File }

export class BackendNotConnectedError extends Error {
  constructor() {
    super('The PishGuard analysis service is not connected.')
    this.name = 'BackendNotConnectedError'
  }
}

const API_URL = import.meta.env.VITE_API_BASE_URL;

async function readReport(response: Response): Promise<AnalysisReport> {
  if (!response.ok) {
    let detail = `${response.status} ${response.statusText}`
    try {
      const err = await response.json()
      if (typeof err?.detail === 'string') detail = err.detail
    } catch {
      // response had no JSON body
    }
    throw new Error(`Backend error: ${detail}`)
  }

  const data = await response.json()

  if (data.engine_connected === false) {
    throw new Error('The phishing detection engine is not connected.')
  }
  if (!data.report) {
    throw new Error('The backend returned no analysis report.')
  }
  return data.report as AnalysisReport
}

export async function analyzeEmail(
  submission: EmailSubmission,
  signal?: AbortSignal
): Promise<AnalysisReport> {
  if (submission.mode === 'file') {
    const form = new FormData()
    form.append('file', submission.file)
    const response = await fetch(`${API_URL}/analyze-eml`, {
      method: 'POST',
      body: form, // do not set Content-Type; the browser adds it
      signal,
    })
    return readReport(response)
  }

  const emailText = [
    submission.sender ? `From: ${submission.sender}` : '',
    submission.subject ? `Subject: ${submission.subject}` : '',
    '',
    submission.body,
  ]
    .filter(Boolean)
    .join('\n')

  const response = await fetch(`${API_URL}/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email_text: emailText }),
    signal,
  })
  return readReport(response)
}