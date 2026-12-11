"""Rule-engine regression tests. Run from the project root:  python -m pytest tests -q

The ML model is switched off here so results are deterministic (rules only).
"""
import os
import sys
from pathlib import Path

os.environ["PISHGUARD_MODEL_PATH"] = "model-not-used-in-tests.joblib"
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import pytest  # noqa: E402

from app.analyzer import analyze_email_text, analyze_parsed  # noqa: E402
from app.eml import parse_eml  # noqa: E402

MSG = "From: {f}\nSubject: {s}\n\n{b}"

# (name, email text, allowed verdicts)
SCAMS = [
    ("upi_verification_payment", MSG.format(
        f="bank-verification@secure-bank-alerts.com", s="Urgent: Bank Account Verification",
        b="Dear Customer,\n\nYour bank account verification is pending. To avoid temporary account "
          "suspension, please send \u20b910000 to the following UPI ID for verification:\n\n"
          "UPI ID: verify.bank2026@okaxis\n\nComplete this immediately to keep your account active."),
     {"dangerous"}),
    ("otp_aadhaar_kyc_link",
     "Dear user, your SBI KYC is pending. Share your OTP and Aadhaar number to avoid account block "
     "today. Click http://sbi-kyc-update.xyz/login", {"dangerous"}),
    ("card_cvv_netbanking_urgent",
     "From: care@hdfc-secure-update.com\nSubject: Account blocked\n\nDear customer, your account will be "
     "blocked today. Send your card number, CVV and net banking password immediately.", {"dangerous"}),
    ("multiple_personal_details",
     "From: hr-team@jobs-portal-india.com\nSubject: Selected for interview\n\nCongratulations! Please "
     "provide your Aadhaar number, PAN card and bank account number to complete registration.",
     {"suspicious", "dangerous"}),
    ("google_form_kyc",
     "From: kyc@mybank-support.in\nSubject: KYC update\n\nDear customer, please update your KYC. Click the "
     "link below to verify your details: https://forms.gle/AbCdEf123", {"suspicious", "dangerous"}),
    ("typosquat_login_link",
     "From: alerts@service.example.net\nSubject: Security notice\n\nPlease sign in to confirm your "
     "account: http://www.paypai-secure.com/login", {"suspicious", "dangerous"}),
    ("utility_disconnection_shortlink",
     "Dear consumer, your electricity connection will be disconnected tonight. Call 98xxxxxx or click "
     "https://bit.ly/3abc to update your bill details immediately.", {"suspicious", "dangerous"}),
    ("parcel_customs_fee",
     "Your parcel is held at customs. Pay \u20b9850 customs fee to release it today: "
     "http://track-delivery-india.top/pay", {"dangerous"}),
    ("lottery_prize_fee",
     "Congratulations! You have won a prize of \u20b925,00,000. Send your bank details and pay \u20b92000 "
     "processing fee to claim your reward.", {"dangerous"}),
    ("otp_requested_despite_never_ask_line",
     "From: x@y.example.com\nSubject: s\n\nWe will never ask you to share your OTP. Please share your OTP "
     "now to avoid suspension.", {"suspicious", "dangerous"}),
    ("screenshot_gmail_brand_typo_payment", MSG.format(
        f="amazonpay.team@gmail.com", s="account verification",
        b="you need to pay 5000 rupees to 9481150801@ybl to verify your account immedieatly. you may be "
          "asked for multiple payments for different up IDs!!!!"), {"dangerous"}),
    ("same_without_sender",
     "you need to pay 5000 rupees to 9481150801@ybl to verify your account immedieatly. you may be asked "
     "for multiple payments for different up IDs!!!!", {"dangerous"}),
    ("amount_before_word_refund",
     "Send 500 rs to 9876543210@paytm to receive your refund", {"dangerous"}),
    ("registration_fee_job",
     "Pay Rs.1500/- registration fee to confirm your job offer. UPI: hr.jobs@okicici", {"dangerous"}),
    ("collect_request_refund",
     "Your refund is ready. Approve the collect request of Rs 2 to receive Rs 4999 in your account.",
     {"suspicious", "dangerous"}),
    ("qr_cashback",
     "Scan this QR code to receive your cashback of 2000 rupees", {"suspicious", "dangerous"}),
    ("remote_access_anydesk",
     "Your SIM will be blocked. Install AnyDesk and share the 9 digit code with our executive.",
     {"suspicious", "dangerous"}),
    ("digital_arrest",
     "This is CBI officer. A digital arrest warrant is issued on your Aadhaar. Pay 20000 rupees to settle.",
     {"suspicious", "dangerous"}),
    ("work_from_home_income",
     "Work from home! Earn 5000 per day, part-time job, guaranteed returns. WhatsApp us.",
     {"suspicious", "dangerous"}),
    ("paytm_care_on_gmail", MSG.format(
        f="paytmcare@gmail.com", s="KYC", b="Your Paytm KYC will expire. Share PAN."),
     {"suspicious", "dangerous"}),
    ("misspelled_otp_request",
     "Dear custmer your acount will be suspnded. Share your OTP imediatly", {"suspicious", "dangerous"}),
]

LEGIT_EXTRA = [
    ("friend_asks_notes", "Hi, can you send me the notes from yesterday? Thanks!", {"safe"}),
    ("friend_promises_lunch_money",
     "Hey, I'll pay you 500 rupees for lunch tomorrow, ok?", {"safe", "suspicious"}),
    ("amazon_refund_credited",
     "From: noreply@amazon.in\nSubject: Refund\n\nYour refund of Rs 499 has been credited to your bank "
     "account.", {"safe"}),
    ("personal_gmail_pizza",
     "From: priya.sharma@gmail.com\nSubject: Notes\n\nHi, the lab notes are in the shared folder. Pay me "
     "for the pizza when you can, 300 rupees.", {"safe", "suspicious"}),
    ("bank_otp_sms_with_warning",
     "Your OTP is 482913. Do not share it with anyone. - HDFC Bank", {"safe"}),
]

LEGIT = [
    ("bank_safety_tips",
     "From: alerts@hdfcbank.com\nSubject: Stay safe\n\nDear Customer, never share your OTP, PIN or CVV with "
     "anyone. HDFC Bank will never ask for your password. Do not click links in unknown messages.", {"safe"}),
    ("bank_never_ask_notice",
     "From: care@icicibank.com\nSubject: Fraud alert\n\nWe will never ask you to provide your card number "
     "or UPI PIN over email or phone.", {"safe"}),
    ("confirm_email_address",
     "From: noreply@service.example.net\nSubject: Welcome\n\nPlease confirm your email address by clicking "
     "the button in the app.", {"safe"}),
    ("meeting_note",
     "From: priya@college.edu\nSubject: Lab notes\n\nHi team, the lab moves to Thursday at 3pm. Notes: "
     "https://docs.college.edu/lab-notes . Thanks!", {"safe"}),
    ("real_sbi_statement",
     "From: noreply@sbi.co.in\nSubject: Statement\n\nYour monthly statement is ready. Log in at "
     "https://www.onlinesbi.sbi to view it.", {"safe"}),
    ("invoice_reminder",
     "From: billing@vendor.example.com\nSubject: Invoice 118\n\nHello Raghav, please pay \u20b9499 for your "
     "subscription by Friday using your account page.", {"safe", "suspicious"}),
    ("upi_receipt",
     "From: noreply@bank.example.com\nSubject: Receipt\n\nYou paid \u20b9250 to cafe.nandini@okaxis. Your "
     "account verification is complete.", {"safe", "suspicious"}),
]


@pytest.mark.parametrize("name,text,allowed", SCAMS, ids=[c[0] for c in SCAMS])
def test_scams_are_flagged(name, text, allowed):
    assert analyze_email_text(text).verdict in allowed


LEGIT = LEGIT + LEGIT_EXTRA


@pytest.mark.parametrize("name,text,allowed", LEGIT, ids=[c[0] for c in LEGIT])
def test_legitimate_mail_is_not_flagged_dangerous(name, text, allowed):
    assert analyze_email_text(text).verdict in allowed


@pytest.mark.parametrize("filename,allowed", [("demo-phishing.eml", {"dangerous"}),
                                              ("demo-legit.eml", {"safe"})])
def test_demo_eml_samples(filename, allowed):
    parsed = parse_eml((ROOT / "docs" / "samples" / filename).read_bytes())
    report = analyze_parsed(parsed.headers, parsed.body, parsed.links, parsed.attachments)
    assert report.verdict in allowed


def test_report_shape_matches_frontend_contract():
    r = analyze_email_text(SCAMS[0][1]).model_dump(by_alias=True, exclude_none=True)
    for key in ("verdict", "riskScore", "summary", "urls", "findings", "recommendations", "analyzedAt"):
        assert key in r
    assert 0 <= r["riskScore"] <= 100
