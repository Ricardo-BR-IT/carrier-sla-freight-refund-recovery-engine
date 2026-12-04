import pytest
from datetime import datetime, timezone, timedelta
from decimal import Decimal
from handler import execute_action, handle_webhook

@pytest.fixture
def base_payload():
    """Standard B2B shipping payload for testing."""
    return {
        "tracking_number": "123456789012",  # Valid FedEx Mod-11/10 checksum
        "promised_delivery_days": 3,
        "shipping_fee_paid": 34.20,
        "carrier_slug": "fedex_priority",
        "origin_zip": "90210",
        "destination_zip": "10001",
        "checkout_timestamp": "2023-11-15T10:30:00Z",
        "currency": "USD"
    }

@pytest.fixture
def tenant_ctx():
    """Mock tenant context for cryptographic operations."""
    return {"api_secret": "test_secret_key_123", "tenant_id": "tnt_8899"}

def test_detect_sla_breach_primary_logic(base_payload, tenant_ctx):
    """
    Test 1: Verifies SLA breach detection for FedEx Priority.
    Nov 15 2023 (Wed) + 3 business days = Nov 20 2023 (Mon).
    FedEx Priority has 0 mins grace period.
    Default actual delivery (if missing) is deadline + 2 hours -> Breach.
    """
    result = execute_action("detect_sla_breach", base_payload, tenant_ctx)
    
    assert result["tracking_number"] == "123456789012"
    assert result["is_breach"] is True
    assert result["status"] == "BREACH_DETECTED"
    assert result["checksum_valid"] is True
    assert "2023-11-20" in result["deadline_iso"]
    assert result["delay_seconds"] == 7200  # 2 hours default delay

def test_calculate_refund_value_ups_grace_period(base_payload, tenant_ctx):
    """
    Test 2: Verifies UPS Ground grace period logic.
    UPS Ground has 120 min grace period. 
    If delivery is exactly 120 mins late, it should NOT be a breach.
    """
    payload = base_payload.copy()
    payload["carrier_slug"] = "ups_ground"
    # Deadline is 2023-11-20T10:30:00+00:00
    # Set actual delivery to exactly 2 hours (120 mins) after deadline
    payload["actual_delivery_timestamp"] = "2023-11-20T12:30:00Z"
    
    result = execute_action("calculate_refund_value", payload, tenant_ctx)
    
    assert result["eligible_for_refund"] is False
    assert result["refund_amount"] == 0.0
    assert result["policy_applied"] == "ups_ground"
    assert result["recovery_score"] == 0.0

def test_export_claim_evidence_integrity(base_payload, tenant_ctx):
    """
    Test 3: Verifies HMAC integrity and claim ID generation.
    """
    payload = base_payload.copy()
    payload["actual_delivery_timestamp"] = "2023-11-21T10:30:00Z" # 1 day late
    
    result = execute_action("export_claim_evidence", payload, tenant_ctx)
    
    assert result["claim_id"].startswith("CLM-")
    assert len(result["integrity_hash"]) == 64  # SHA-256 hex length
    assert result["ready_for_submission"] is True
    assert result["evidence_bundle"]["shipping_cost"] == 34.2
    
    # Verify signature changes if secret changes
    alt_ctx = {"api_secret": "different_secret"}
    alt_result = execute_action("export_claim_evidence", payload, alt_ctx)
    assert result["integrity_hash"] != alt_result["integrity_hash"]

def test_handle_webhook_apify_event(base_payload, tenant_ctx):
    """
    Test 4: Verifies handle_webhook mapping for Apify Actor events.
    ACTOR.RUN.SUCCEEDED should map to calculate_refund_value.
    """
    event_type = "ACTOR.RUN.SUCCEEDED"
    # Ensure it's a breach so we see a refund
    payload = base_payload.copy()
    payload["actual_delivery_timestamp"] = "2023-11-25T10:30:00Z"
    
    response = handle_webhook(event_type, payload, tenant_ctx)
    
    assert response["handled"] is True
    assert response["event_type"] == event_type
    engine_out = response["engine_output"]
    assert engine_out["eligible_for_refund"] is True
    assert engine_out["refund_amount"] == 34.20

def test_boundary_and_invalid_inputs(tenant_ctx):
    """
    Test 5: Resilience against zero values, invalid types, and unknown carriers.
    """
    # 1. Invalid payload type
    with pytest.raises(ValueError, match="Payload must be a dictionary"):
        execute_action("detect_sla_breach", ["not", "a", "dict"], tenant_ctx)
    
    # 2. Zero shipping fee and unknown carrier
    minimal_payload = {
        "tracking_number": "SHORT",
        "shipping_fee_paid": 0,
        "carrier_slug": "unknown_express"
    }
    result = execute_action("calculate_refund_value", minimal_payload, tenant_ctx)
    assert result["refund_amount"] == 0.0
    assert result["policy_applied"] == "unknown_express" # Returns slug but uses generic policy
    
    # 3. Generic postal policy (refund_pct: 0.0)
    postal_payload = {
        "tracking_number": "POSTAL12345",
        "carrier_slug": "generic_postal",
        "shipping_fee_paid": 10.0,
        "actual_delivery_timestamp": "2025-01-01T10:00:00Z"
    }
    res_postal = execute_action("calculate_refund_value", postal_payload, tenant_ctx)
    assert res_postal["eligible_for_refund"] is False # generic_postal guaranteed is False

def test_fedex_checksum_validation(tenant_ctx):
    """
    Test 6: Specific Modulo-11/10 validation for FedEx.
    """
    # Valid FedEx Priority 12-digit: 123456789012
    # (1*3 + 2*1 + 3*7 + 4*3 + 5*1 + 6*7 + 7*3 + 8*1 + 9*7 + 0*3 + 1*1) = 178
    # 178 % 11 = 2. 2 % 10 = 2. Last digit is 2.
    valid_payload = {"tracking_number": "123456789012", "carrier_slug": "fedex_priority"}
    invalid_payload = {"tracking_number": "123456789013", "carrier_slug": "fedex_priority"}
    
    res_valid = execute_action("detect_sla_breach", valid_payload, tenant_ctx)
    res_invalid = execute_action("detect_sla_breach", invalid_payload, tenant_ctx)
    
    assert res_valid["checksum_valid"] is True
    assert res_invalid["checksum_valid"] is False

def test_business_day_weekend_skip(base_payload, tenant_ctx):
    """
    Test 7: Ensures Friday + 1 business day is Monday.
    """
    payload = base_payload.copy()
    payload["checkout_timestamp"] = "2023-11-17T10:00:00Z" # Friday
    payload["promised_delivery_days"] = 1
    
    result = execute_action("detect_sla_breach", payload, tenant_ctx)
    # Deadline should be Monday Nov 20
    assert "2023-11-20" in result["deadline_iso"]

def test_unknown_action_fallback(base_payload, tenant_ctx):
    """
    Test 8: Verifies behavior when an unsupported action is passed.
    """
    result = execute_action("invalid_action_name", base_payload, tenant_ctx)
    assert result["status"] == "unknown_action"
    assert result["processed"] is False

def test_webhook_default_mapping(base_payload, tenant_ctx):
    """
    Test 9: Verifies that unknown webhooks default to detect_sla_breach.
    """
    response = handle_webhook("some.random.event", base_payload, tenant_ctx)
    assert response["engine_output"]["status"] in ["BREACH_DETECTED", "SLA_MET"]
    assert "is_breach" in response["engine_output"]

def test_decimal_rounding_precision(tenant_ctx):
    """
    Test 10: Verifies ROUND_HALF_UP logic for refund amounts.
    """
    payload = {
        "tracking_number": "ROUNDTEST",
        "carrier_slug": "fedex_priority",
        "shipping_fee_paid": 34.255, # Should round to 34.26
        "promised_delivery_days": 1,
        "checkout_timestamp": "2023-01-01T10:00:00Z",
        "actual_delivery_timestamp": "2023-01-10T10:00:00Z"
    }
    result = execute_action("calculate_refund_value", payload, tenant_ctx)
    assert result["refund_amount"] == 34.26

if __name__ == "__main__":
    pytest.main([__file__])