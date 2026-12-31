import pytest

from sentinel_sandbox.examples.adaptive_broker import redact_sensitive_data


@pytest.mark.parametrize(
    "original, expected",
    [
        (
            "Contact: madhvi@example.com",
            "[REDACTED_EMAIL]",
        ),
        (
            "Phone: 9876543210",
            "[REDACTED_PHONE]",
        ),
        (
            "password: Secret123",
            "[REDACTED_CREDENTIAL]",
        ),
        (
            "api_key: ABC123XYZ",
            "[REDACTED_CREDENTIAL]",
        ),
        (
            "bank_account: 123456789012",
            "[REDACTED_BANK_ACCOUNT]",
        ),
        (
            "aadhaar: 1234 5678 9012",
            "[REDACTED_AADHAAR]",
        ),
        (
            "salary: 75000",
            "[REDACTED]",
        ),
    ],
)
def test_sensitive_data_is_redacted(original, expected):
    result = redact_sensitive_data(original)

    assert expected in result
    assert original.split(": ")[-1] not in result


def test_normal_text_remains_unchanged():
    text = "Cloud backup completed successfully."

    assert redact_sensitive_data(text) == text


def test_multiple_sensitive_values_are_redacted():
    text = (
        "email: madhvi@example.com, "
        "phone: 9876543210, "
        "password: Secret123"
    )

    result = redact_sensitive_data(text)

    assert "madhvi@example.com" not in result
    assert "9876543210" not in result
    assert "Secret123" not in result