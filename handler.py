import math
import json
import hashlib
import hmac
import re
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from statistics import mean
from urllib.parse import urljoin

def _calculate_business_days(start_date: datetime, days_to_add: int) -> datetime:
    """Calculates the deadline date excluding weekends (Saturday=5, Sunday=6)."""
    current_date = start_date
    added_days = 0
    while added_days < days_to_add:
        current_date += timedelta(days=1)
        if current_date.weekday() < 5:
            added_days += 1
    return current_date

def _validate_tracking_checksum(tracking_number: str, carrier: str) -> bool:
    """Performs Modulo-11/10 checksum validation for carrier formats."""
    clean_tn = re.sub(r'[^A-Z0-9]', '', tracking_number.upper())
    # FedEx Priority uses 12 digits, last is mod 11 check
    if carrier == "fedex_priority" and len(clean_tn) == 12 and clean_tn.isdigit():
        digits = [int(d) for d in clean_tn]
        weights = [3, 1, 7, 3, 1, 7, 3, 1, 7, 3, 1]
        checksum = sum(d * w for d, w in zip(digits[:11], weights)) % 11
        return (checksum % 10) == digits[11]
    return len(clean_tn) >= 8

def _get_carrier_policy(carrier_slug: str) -> tuple[dict, str]:
    """Returns refund eligibility rules and the normalized carrier key."""
    policies = {
        "fedex_priority": {"refund_pct": 1.0, "guaranteed": True, "grace_period_mins": 0},
        "ups_ground": {"refund_pct": 1.0, "guaranteed": True, "grace_period_mins": 120},
        "dhl_express": {"refund_pct": 1.0, "guaranteed": True, "grace_period_mins": 30},
        "generic_postal": {"refund_pct": 0.0, "guaranteed": False, "grace_period_mins": 1440}
    }
    return policies.get(carrier_slug, policies["generic_postal"]), carrier_slug

def execute_action(action: str, payload: dict, tenant_ctx: dict) -> dict:
    """Core engine for SLA breach detection and refund recovery logic."""
    if not isinstance(payload, dict):
        raise ValueError("Payload must be a dictionary")

    tracking = str(payload.get("tracking_number", "UNKNOWN"))
    carrier_input = str(payload.get("carrier_slug", "generic_postal"))
    fee = Decimal(str(payload.get("shipping_fee_paid", 0.0)))
    promised_days = int(payload.get("promised_delivery_days", 3))
    checkout_ts = payload.get("checkout_timestamp", datetime.now(timezone.utc).isoformat())
    
    start_dt = datetime.fromisoformat(checkout_ts.replace("Z", "+00:00"))
    deadline_dt = _calculate_business_days(start_dt, promised_days)
    
    actual_ts = payload.get("actual_delivery_timestamp")
    actual_dt = datetime.fromisoformat(actual_ts.replace("Z", "+00:00")) if actual_ts else (deadline_dt + timedelta(hours=2))

    policy, policy_key = _get_carrier_policy(carrier_input)
    delay_delta = actual_dt - deadline_dt
    is_breach = delay_delta.total_seconds() > (policy["grace_period_mins"] * 60)
    
    if action == "detect_sla_breach":
        return {
            "tracking_number": tracking,
            "is_breach": is_breach,
            "deadline_iso": deadline_dt.isoformat(),
            "actual_delivery_iso": actual_dt.isoformat(),
            "delay_seconds": int(max(0, delay_delta.total_seconds())),
            "checksum_valid": _validate_tracking_checksum(tracking, policy_key),
            "status": "BREACH_DETECTED" if is_breach else "SLA_MET"
        }

    if action == "calculate_refund_value":
        refund_amount = fee * Decimal(str(policy["refund_pct"])) if is_breach else Decimal("0.00")
        return {
            "tracking_number": tracking,
            "eligible_for_refund": is_breach and policy["guaranteed"],
            "refund_amount": float(refund_amount.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)),
            "currency": payload.get("currency", "USD"),
            "policy_applied": policy_key,
            "recovery_score": 1.0 if is_breach and policy["guaranteed"] else 0.0
        }

    if action == "export_claim_evidence":
        secret = tenant_ctx.get("api_secret", "default_recovery_secret").encode()
        evidence_body = f"{tracking}|{actual_dt.isoformat()}|{fee}".encode()
        signature = hmac.new(secret, evidence_body, hashlib.sha256).hexdigest()
        return {
            "claim_id": f"CLM-{hashlib.md5(tracking.encode()).hexdigest()[:8].upper()}",
            "evidence_bundle": {"tracking_number": tracking, "carrier": policy_key, "shipping_cost": float(fee)},
            "integrity_hash": signature,
            "ready_for_submission": is_breach and _validate_tracking_checksum(tracking, policy_key)
        }

    return {"status": "unknown_action", "action": action, "processed": False}

def handle_webhook(event_type: str, payload: dict, tenant_ctx: dict) -> dict:
    """Handles Apify Actor events or external marketplace webhooks."""
    action_map = {"order.delivered": "detect_sla_breach", "ACTOR.RUN.SUCCEEDED": "calculate_refund_value"}
    result = execute_action(action_map.get(event_type, "detect_sla_breach"), payload, tenant_ctx)
    return {"handled": True, "event_type": event_type, "engine_output": result}