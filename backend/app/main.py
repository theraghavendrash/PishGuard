from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from .analyzer import analyze_email_text, analyze_parsed
from .eml import MAX_EML_BYTES, parse_eml
from .ml_model import load_model

app = FastAPI(
    title="PishGuard",
    description="AI-powered phishing email detection and analysis API",
    version="1.0.0",
)

# Allow requests from the React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


load_model()  # load the trained model once at startup (rules-only if it is missing)


class EmailRequest(BaseModel):
    email_text: str


def _response(report):
    return {
        "engine_connected": True,
        "report": report.model_dump(by_alias=True, exclude_none=True),
    }


@app.get("/")
def home():
    return {"message": "PishGuard API is running", "status": "running"}


@app.get("/health")
def health_check():
    return {"status": "healthy", "model_loaded": load_model() is not None}


@app.post("/analyze")
def analyze_email(request: EmailRequest):
    email_text = request.email_text.strip()

    if not email_text:
        raise HTTPException(status_code=400, detail="Email content cannot be empty")
    if len(email_text) > 200_000:
        raise HTTPException(status_code=413, detail="Email is too large to analyze")

    return _response(analyze_email_text(email_text))


@app.post("/analyze-eml")
async def analyze_eml(file: UploadFile = File(...)):
    raw = await file.read(MAX_EML_BYTES + 1)
    if not raw:
        raise HTTPException(status_code=400, detail="The uploaded file is empty")
    if len(raw) > MAX_EML_BYTES:
        raise HTTPException(status_code=413, detail="The file is larger than 10 MB")

    try:
        parsed = parse_eml(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    report = analyze_parsed(parsed.headers, parsed.body, parsed.links, parsed.attachments)
    return _response(report)
