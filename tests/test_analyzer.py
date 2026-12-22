import pytest

from app.analyzer import analyze_url, analyze_urls, defang
from app.cli import read_urls
from pathlib import Path


def ids(url):
    return {s["id"] for s in analyze_url(url)["signals"]}


@pytest.mark.parametrize("url", [
    "https://www.google.com/search?q=cats", "https://github.com/anthropics",
    "https://login.microsoft.com/", "https://accounts.google.com/signin/verify",
    "https://pineapple.com/", "https://example.org/docs/page.html", "example.com/path",
    "https://www.paypal.com/signin", "https://mail.google.com/mail/u/0/",
])
def test_ordinary_urls_score_low(url):
    result = analyze_url(url)
    assert result["verdict"] == "low" and result["score"] < 20


@pytest.mark.parametrize("url, signal", [
    ("http://192.0.2.15/login", "ip_host"),
    ("http://[2001:db8::1]/x", "ip_host"),
    ("http://user@evil.example/", "userinfo_in_url"),
    ("https://xn--pple-43d.example/", "punycode"),
    ("https://аpple.example/", "non_ascii_host"),
    ("http://paypal.com.evil.example/", "brand_impersonation"),
    ("http://paypa1-help.example/", "lookalike_characters"),
    ("http://micr0soft.example/", "lookalike_characters"),
    ("https://example.zip/", "suspicious_tld"),
    ("https://a.b.c.d.example.com/", "many_subdomains"),
    ("https://a-b-c-d.example.com/", "many_hyphens"),
    ("https://bit.ly/abc", "url_shortener"),
    ("http://example.com/", "no_https"),
    ("https://example.com:8443/", "nonstandard_port"),
    ("https://example.com/?next=https://other.example", "embedded_url"),
    ("https://example.com/" + "a" * 120, "long_url"),
    ("https://example.com/" + "a" * 250, "very_long_url"),
    ("https://example.com/" + "%41" * 6, "heavy_encoding"),
    ("https://example.com/\u200bx", "hidden_characters"),
    ("javascript:alert(1)", "dangerous_scheme"),
    ("data:text/html,<b>x</b>", "dangerous_scheme"),
    ("https://example.com/login/verify", "suspicious_keywords"),
])
def test_signal_detected(url, signal):
    assert signal in ids(url)


def test_single_keyword_and_official_domain_not_flagged():
    assert "suspicious_keywords" not in ids("https://example.com/login")
    assert "brand_impersonation" not in ids("https://login.microsoft.com/")
    assert "brand_impersonation" not in ids("https://notapple.example/")


def test_score_and_verdict_bands():
    high = analyze_url("http://paypal.com.account-verify.example.top/login")
    assert high["verdict"] == "high_risk" and high["score"] >= 50
    assert analyze_url("http://192.0.2.15/secure/login.php")["verdict"] == "suspicious"
    assert analyze_url("javascript:alert(1)" + "\u200b")["score"] == 55


def test_score_capped_at_100():
    url = "http://user@paypal.com.micr0soft.a.b.example-x-y-z.zip:8080/login/verify?u=http://x" + "a" * 250
    assert analyze_url(url)["score"] == 100


def test_output_is_defanged_and_json_safe():
    result = analyze_url("http://evil.example/x")
    assert result["url_defanged"] == "hxxp://evil[.]example/x" and "http" not in result["url_defanged"]
    assert "does not" in result["interpretation"] or "cannot" in result["interpretation"]
    assert defang("http://a.b\x00c") == "hxxp://a[.]bc"


@pytest.mark.parametrize("bad", [None, 5, [], {}, b"http://x", "", "   ", "http://", "http://[::1", "x" * 3000])
def test_invalid_inputs_never_raise(bad):
    assert analyze_url(bad)["status"] == "invalid_input"


def test_unicode_and_odd_inputs_safe():
    assert analyze_url("https://例え.jp/パス")["status"] == "completed"
    assert analyze_url("HTTP://EXAMPLE.COM/")["host"] == "example.com"
    assert analyze_url("ftp://files.example.com/a")["status"] == "completed"


def test_batch():
    report = analyze_urls(["https://github.com/", "http://192.0.2.1/login", None])
    assert report["count"] == 3 and report["flagged"] == 1
    assert report["results"][2]["status"] == "invalid_input"
    assert analyze_urls("not a list")["status"] == "invalid_input"
    assert analyze_urls([])["highest_score"] == 0


def test_sample_file_expected_verdicts():
    path = Path(__file__).resolve().parents[1] / "sample_data" / "urls.txt"
    verdicts = [r["verdict"] for r in analyze_urls(read_urls(path))["results"]]
    assert verdicts == ["high_risk", "suspicious", "suspicious", "high_risk", "suspicious",
                        "low", "low", "low", "low", "low"]
