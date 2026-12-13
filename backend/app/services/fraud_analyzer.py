"""UPI/Financial Fraud, Digital Arrest, and Investment Scam pattern analyzer."""

import re
from datetime import datetime, timezone
from typing import Any, Dict, List

FRAUD_RULES = {
    "fake_payment_confirmation": {
        "patterns": [r"credited to your account", r"payment received.*click", r"transaction.*verify", r"rs\.?\s*\d+.*received.*confirm"],
        "severity": "high",
        "weight": 25,
        "title": "Possible Fake Payment Confirmation",
        "explanation": "Scammers send forged SMS/WhatsApp payment alerts to trick victims into shipping goods or returning money.",
    },
    "qr_code_scam": {
        "patterns": [r"scan.*qr.*receive", r"qr code.*claim", r"scan.*get\s*(cashback|refund|money)"],
        "severity": "high",
        "weight": 30,
        "title": "QR Code Payment Trap",
        "explanation": "Scanning a UPI QR code and entering a PIN always DEBITS money; you never need to scan a QR code or enter a PIN to receive funds.",
    },
    "collect_request_scam": {
        "patterns": [r"collect request", r"approve.*upi.*receive", r"enter.*upi\s*pin.*receive", r"pay\s*request.*refund"],
        "severity": "high",
        "weight": 30,
        "title": "UPI Collect-Request Scam Indicator",
        "explanation": "Approving a UPI collect request or entering your UPI PIN sends money out of your account.",
    },
    "bank_support_impersonation": {
        "patterns": [r"kyc.*expired", r"account.*blocked", r"bank\s*(manager|executive|support)", r"pan.*update.*urgently", r"sim.*block"],
        "severity": "high",
        "weight": 24,
        "title": "Bank or Support Staff Impersonation",
        "explanation": "Legitimate banks do not threaten immediate account suspension via random links or ask for sensitive credentials.",
    },
    "fake_refund": {
        "patterns": [r"refund.*link", r"claim.*refund", r"cashback.*claim", r"failed\s*order.*refund"],
        "severity": "medium",
        "weight": 20,
        "title": "Fake Refund / Cashback Lure",
        "explanation": "Fraudsters pose as e-commerce or customer care agents offering instant refunds via external links or screen-sharing apps.",
    },
    "otp_pin_request": {
        "patterns": [r"share.*otp", r"send.*otp", r"tell.*pin", r"upi\s*pin", r"cvv", r"anydesk|teamviewer|quicksupport"],
        "severity": "high",
        "weight": 35,
        "title": "OTP / PIN / Remote-Access Request",
        "explanation": "Requesting OTP, UPI PIN, CVV, or screen-sharing apps (AnyDesk/TeamViewer) is a definitive sign of financial fraud.",
    },
    "digital_arrest_threat": {
        "patterns": [
            r"digital\s*arrest",
            r"cbi|ncb|ed\s*notice|enforcement\s*directorate|cyber\s*police|customs\s*department|trai",
            r"arrest\s*warrant",
            r"aadhaar.*money\s*laundering",
            r"fedex|dhl.*parcel.*drugs",
            r"stay\s*on\s*(video|skype|whatsapp)\s*call",
        ],
        "severity": "high",
        "weight": 35,
        "title": "Digital Arrest / Law Enforcement Impersonation",
        "explanation": "Indian law enforcement agencies NEVER conduct 'digital arrests' over video calls or demand money to clear a case.",
    },
    "immediate_payment_demand": {
        "patterns": [r"transfer\s*(immediately|now|within)", r"pay\s*fine\s*immediately", r"escrow\s*account", r"rbi\s*verification\s*account", r"avoid\s*arrest"],
        "severity": "high",
        "weight": 30,
        "title": "Coercive Immediate Payment Demand",
        "explanation": "Demanding urgent transfers to 'safe', 'escrow', or 'verification' accounts under threat is a classic extortion tactic.",
    },
    "guaranteed_investment_returns": {
        "patterns": [
            r"guaranteed\s*(return|profit|income)",
            r"\b(100%|200%|300%|10x|double\s*money)\b",
            r"vip\s*(trading|stock|crypto)\s*group",
            r"sebi\s*registered.*guaranteed",
            r"daily\s*profit",
            r"task\s*scam|prepaid\s*task|like\s*and\s*earn",
        ],
        "severity": "high",
        "weight": 28,
        "title": "Guaranteed Return / Task Investment Scam",
        "explanation": "No legitimate investment guarantees fixed high returns or requires upfront 'prepaid task' deposits.",
    },
    "urgency_pressure": {
        "patterns": [r"urgent", r"within\s*\d+\s*(minutes|hours)", r"last\s*chance", r"legal\s*action", r"immediately"],
        "severity": "medium",
        "weight": 12,
        "title": "High-Pressure Urgency Tactic",
        "explanation": "Artificial time pressure is used to stop victims from verifying claims with family or official channels.",
    },
}


def analyze_fraud_text(
    message_text: str,
    category: str = "upi_financial",
    sender_info: str | None = None,
    amount_mentioned: str | None = None,
) -> Dict[str, Any]:
    """Analyze suspicious payment, digital arrest, or investment scam text."""
    text = (message_text or "").strip()
    lowered = text.lower()

    matched_indicators: List[Dict[str, Any]] = []
    score = 0

    for rule_key, rule in FRAUD_RULES.items():
        hits = []
        for pattern in rule["patterns"]:
            m = re.search(pattern, lowered)
            if m:
                hits.append(m.group(0))
        if hits:
            score += rule["weight"]
            matched_indicators.append(
                {
                    "rule": rule_key,
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "matched_phrases": hits[:4],
                    "explanation": rule["explanation"],
                }
            )

    risk_score = min(100, score)
    if risk_score >= 60:
        risk_level = "High"
    elif risk_score >= 25:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    recommendations = [
        "Do NOT share OTPs, UPI PINs, passwords, or install remote-access apps.",
        "Do NOT transfer money to 'verification', 'escrow', or unknown personal accounts.",
        "Verify independently by calling your bank's official number from the back of your card.",
        "If money was lost or coerced, call 1930 immediately and file a complaint at https://cybercrime.gov.in/.",
    ]

    return {
        "category": category,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "sender_info": sender_info,
        "amount_mentioned": amount_mentioned,
        "matched_indicators": matched_indicators,
        "indicator_count": len(matched_indicators),
        "limitations": [
            "AETHRIX does NOT have access to banking systems, UPI NPCI servers, or transaction verification.",
            "Analysis is based strictly on linguistic and scam-pattern indicators in the submitted text.",
        ],
        "recommended_safety_steps": recommendations,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
