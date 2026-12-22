import pytest

from phishing_checker import analyze, distance, main, registered_domain


@pytest.mark.parametrize(
    "url",
    [
        "https://allegro.pl/moje-allegro/login",
        "https://www.google.com/search?q=login",
        "https://online.mbank.pl/pl/Login",
        "https://github.com/Kacpero1406",
        "https://pl.wikipedia.org/wiki/Phishing",
        "https://www.applebees.com/menu",
        "wp.pl",
    ],
)
def test_normal_pages_are_not_flagged(url):
    assert analyze(url).verdict == "brak oznak phishingu"


@pytest.mark.parametrize(
    "url",
    [
        "http://inpost-doplata.top/platnosc",
        "https://allegro.pl.oferta-123.xyz/login",
        "https://a11egro.click/logowanie",
        "https://paypa1.com.konto.icu/verify",
        "http://google.com@192.0.2.5/login",
    ],
)
def test_phishing_is_high_risk(url):
    assert analyze(url).verdict == "wysokie ryzyko"


def test_cyrillic_and_punycode_lookalikes():
    fake = "аllegro.pl"
    encoded = fake.encode("idna").decode()
    assert encoded.startswith("xn--")
    for host in (fake, encoded):
        assert "Nazwa marki w obcej domenie: allegro" in analyze(f"https://{host}/").reasons


def test_registered_domain():
    assert registered_domain("sklep.example.com.pl") == "example.com.pl"
    assert registered_domain("a.b.example.pl") == "example.pl"


def test_distance():
    assert distance("allegro", "alegro") == 1
    assert distance("", "abc") == 3


@pytest.mark.parametrize("url", ["javascript://alert(1)", "ftp://example.com", "http://", "http://a:99999/"])
def test_invalid_addresses(url):
    assert main([url]) == 2


def test_exit_code(capsys):
    assert main(["https://allegro.pl"]) == 0
    assert main(["https://bit.ly/abc", "--json"]) == 1
    assert "Skrócony link" in capsys.readouterr().out
