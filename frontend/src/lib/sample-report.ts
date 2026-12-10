import type { AnalysisReport } from './analysis'

/**
 * Illustrative data used only to preview the report layout.
 * It is always rendered behind a "Sample data" label and never
 * associated with a message the user submitted.
 */
export const SAMPLE_REPORT: AnalysisReport = {
  verdict: 'dangerous',
  riskScore: 86,
  summary:
    'The message impersonates an internal payroll team, pressures the reader with a short deadline, and links to a lookalike domain that requests credentials.',
  sender: {
    from: 'Payroll Services <payroll@acme-hr-portal.co>',
    replyTo: 'support@acme-hr-help.net',
    returnPath: 'bounce@mailer-7731.example',
    severity: 'dangerous',
    note: 'The display name suggests an internal team, but the sending domain is external and differs from the reply-to domain.',
  },
  urls: [
    {
      displayedText: 'Verify account',
      destination: 'http://acme-hr-portal.co/login?session=…',
      domain: 'acme-hr-portal.co',
      severity: 'dangerous',
      note: 'Unencrypted link to a recently registered lookalike domain that hosts a sign-in form.',
    },
    {
      displayedText: 'Privacy policy',
      destination: 'https://www.acme.com/privacy',
      domain: 'acme.com',
      severity: 'safe',
      note: 'Points to the legitimate organisation domain. Often included to make a message look authentic.',
    },
  ],
  findings: [
    {
      id: 'urgency',
      category: 'language',
      severity: 'dangerous',
      title: 'Manufactured urgency',
      explanation: 'A two-hour deadline tied to a missed salary payment is a common pressure tactic to prevent careful verification.',
      evidence: '“verify your details within 2 hours to avoid a delay”',
    },
    {
      id: 'mismatch',
      category: 'url',
      severity: 'dangerous',
      title: 'Link text hides its destination',
      explanation: 'The button label does not reveal that it leads to an external domain unrelated to the claimed sender.',
    },
    {
      id: 'authority',
      category: 'language',
      severity: 'suspicious',
      title: 'Appeal to authority',
      explanation: 'The message claims to come from an internal department to borrow trust the sender has not earned.',
      evidence: '“Payroll Services”',
    },
    {
      id: 'attachment',
      category: 'attachment',
      severity: 'safe',
      title: 'No attachments present',
      explanation: 'The message contains no attached files, so no attachment-based indicators apply.',
    },
  ],
  recommendations: [
    'Do not click the link or enter credentials.',
    'Contact your payroll team through a known channel, not by replying.',
    'Report the message to your security team, then delete it.',
  ],
  analyzedAt: '2026-01-01T09:00:00.000Z',
}
