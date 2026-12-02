from emailguardian.text import clean_email_text, extract_urls

def test_extract_urls():
    assert extract_urls("Visit https://example.com/path.") == ["https://example.com/path"]

def test_clean_html():
    assert "Hello" in clean_email_text("<p>Hello&nbsp;world</p>")
