from fastapi import FastAPI
from pydantic import BaseModel, Field
from typing import List

app = FastAPI(title="Bank PAM Intelligence", version="1.0.0")

class Activity(BaseModel):
    failed_logins_1h: int = Field(ge=0, le=10000)
    distinct_assets_24h: int = Field(ge=0, le=10000)
    off_hours: bool = False
    privileged_command_count: int = Field(ge=0, le=100000)
    new_source_ip: bool = False
    approved_ticket: bool = True

@app.get("/health")
def health():
    return {"status": "UP", "service": "pam-intelligence"}

@app.post("/v1/score")
def score(a: Activity):
    # Transparent baseline heuristic. Calibrate with bank-approved labeled data before production use.
    score = 0
    reasons: List[str] = []
    if a.failed_logins_1h >= 5:
        score += 20; reasons.append("Repeated failed authentication")
    if a.distinct_assets_24h >= 8:
        score += 15; reasons.append("Unusually broad asset access")
    if a.off_hours:
        score += 10; reasons.append("Access outside approved business hours")
    if a.privileged_command_count >= 40:
        score += 20; reasons.append("High privileged command volume")
    if a.new_source_ip:
        score += 15; reasons.append("New source IP")
    if not a.approved_ticket:
        score += 30; reasons.append("No approved change or access ticket")
    score = min(score, 100)
    severity = "CRITICAL" if score >= 80 else "HIGH" if score >= 60 else "MEDIUM" if score >= 30 else "LOW"
    return {"risk_score": score, "severity": severity, "reasons": reasons,
            "decision": "REVIEW_REQUIRED" if score >= 60 else "ADVISORY_ONLY",
            "autonomous_access_grant": False}
