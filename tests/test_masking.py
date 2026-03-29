from reposcrub.masking import looks_like_placeholder, mask_value, sanitize_inline_secret


def test_mask_value_hides_middle():
    masked = mask_value("sk_test_abcdefghijklmnopqrstuvwxyz")
    assert masked.startswith("sk_t")
    assert masked.endswith("yz")
    assert "abcdef" not in masked


def test_placeholder_detection():
    assert looks_like_placeholder("<REDACTED>")
    assert looks_like_placeholder("changeme")
    assert not looks_like_placeholder("sk_test_1234567890")


def test_sanitize_inline_secret_masks_assignment():
    line = "API_KEY=sk_test_1234567890"
    sanitized = sanitize_inline_secret(line)
    assert "sk_test_1234567890" not in sanitized
    assert sanitized.startswith("API_KEY=")
