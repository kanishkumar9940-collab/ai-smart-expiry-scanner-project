import json

import httpx
import pytest
from pydantic import SecretStr

from app.core.config import settings
from app.services import groq_extraction_service
from app.services.groq_extraction_service import (
    GROQ_CHAT_COMPLETIONS_URL,
    GroqExtractionError,
)
from app.services.scan_service import ScanService

OCR_TEXT = "MILK BATCH A100 MFG 01/01/2026 EXP 01/01/2027"


def _candidate_items():
    from app.services.invoice_service import extract_items

    return extract_items(OCR_TEXT)


def _groq_response(expiry_date="2027-01-01"):
    return httpx.Response(
        200,
        request=httpx.Request("POST", GROQ_CHAT_COMPLETIONS_URL),
        json={
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "items": [
                                    {
                                        "item_index": 0,
                                        "product_name": "MILK",
                                        "mfg_date": "2026-01-01",
                                        "expiry_date": expiry_date,
                                        "batch_number": "A100",
                                        "confidence": 0.91,
                                    }
                                ]
                            }
                        )
                    }
                }
            ]
        },
    )


def _configure_groq(monkeypatch):
    monkeypatch.setattr(settings, "groq_api_key", SecretStr("test-groq-key"))
    monkeypatch.setattr(settings, "groq_model", "openai/gpt-oss-120b")


def test_groq_request_uses_model_auth_and_parses_grounded_fields(monkeypatch):
    _configure_groq(monkeypatch)
    calls = []

    def fake_post(url, **kwargs):
        calls.append((url, kwargs))
        return _groq_response()

    monkeypatch.setattr(groq_extraction_service.httpx, "post", fake_post)
    fields = groq_extraction_service.extract_fields(OCR_TEXT, _candidate_items())[0]

    url, request = calls[0]
    assert url == GROQ_CHAT_COMPLETIONS_URL
    assert request["headers"]["Authorization"] == "Bearer test-groq-key"
    assert request["json"]["model"] == "openai/gpt-oss-120b"
    assert request["json"]["response_format"]["type"] == "json_schema"
    assert fields.product_name == "MILK"
    assert fields.mfg_date.isoformat() == "2026-01-01"
    assert fields.expiry_date.isoformat() == "2027-01-01"
    assert fields.batch_number == "A100"
    assert fields.confidence == 0.91


def test_groq_invalid_json_response_is_reported(monkeypatch):
    _configure_groq(monkeypatch)
    response = httpx.Response(
        200,
        request=httpx.Request("POST", GROQ_CHAT_COMPLETIONS_URL),
        json={"choices": [{"message": {"content": "{not-json"}}]},
    )
    monkeypatch.setattr(groq_extraction_service.httpx, "post", lambda *_args, **_kwargs: response)

    with pytest.raises(GroqExtractionError, match="invalid structured response"):
        groq_extraction_service.extract_fields(OCR_TEXT, _candidate_items())


def test_unsupported_expiry_date_is_rejected_against_ocr(monkeypatch):
    _configure_groq(monkeypatch)
    monkeypatch.setattr(
        groq_extraction_service.httpx,
        "post",
        lambda *_args, **_kwargs: _groq_response("2030-01-01"),
    )

    fields = groq_extraction_service.extract_fields(OCR_TEXT, _candidate_items())[0]

    assert fields.mfg_date.isoformat() == "2026-01-01"
    assert fields.expiry_date is None


def test_groq_timeout_is_reported_without_leaking_request_details(monkeypatch):
    _configure_groq(monkeypatch)

    def timed_out(*_args, **_kwargs):
        raise httpx.ReadTimeout("request timed out")

    monkeypatch.setattr(groq_extraction_service.httpx, "post", timed_out)
    with pytest.raises(GroqExtractionError, match="timed out"):
        groq_extraction_service.extract_fields(OCR_TEXT, _candidate_items())


def test_empty_ocr_skips_groq_request(monkeypatch):
    _configure_groq(monkeypatch)

    def forbidden_request(*_args, **_kwargs):
        pytest.fail("Empty OCR text must not call Groq")

    monkeypatch.setattr(groq_extraction_service.httpx, "post", forbidden_request)

    assert groq_extraction_service.extract_fields("  \n", _candidate_items()) == {}


def test_ocr_first_scan_calls_groq_once_and_keeps_fallback_on_failure(monkeypatch):
    monkeypatch.setattr(settings, "product_detector_mode", "ocr_first")
    calls = []

    def fail_groq(raw_text, items):
        calls.append((raw_text, items))
        raise GroqExtractionError("Groq API request timed out")

    monkeypatch.setattr(groq_extraction_service, "extract_fields", fail_groq)
    result = ScanService.analyze(b"image", "milk.png", OCR_TEXT)

    assert len(calls) == 1
    assert result.items[0].product_name == "MILK"
    assert result.items[0].expiry_date.isoformat() == "2027-01-01"
    assert result.ai_warning == (
        "Groq API request timed out. Existing OCR-derived values were preserved."
    )


def test_ocr_first_scan_reuses_one_groq_result_for_product_preview(monkeypatch):
    monkeypatch.setattr(settings, "product_detector_mode", "ocr_first")
    calls = []
    grounded_fields = groq_extraction_service.GroundedScanFields(confidence=0.87)

    def extract_once(raw_text, items):
        calls.append((raw_text, items))
        return {0: grounded_fields}

    monkeypatch.setattr(groq_extraction_service, "extract_fields", extract_once)
    result = ScanService.analyze(b"image", "milk.png", OCR_TEXT)

    assert len(calls) == 1
    assert result.items[0].ai_confidence == 0.87
    assert result.product_analysis.products[0].ai_confidence == 0.87
