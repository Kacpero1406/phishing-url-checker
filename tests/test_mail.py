from pathlib import Path

from phishing_checker import main
from phishing_mail import analyze_mail

EXAMPLE = Path(__file__).parent.parent / "examples" / "phishing.eml"


def mail(headers="", body="Cześć", kind="text/plain"):
    return f"Subject: Test\r\n{headers}Content-Type: {kind}; charset=utf-8\r\n\r\n{body}".encode()


def test_example_message():
    report = analyze_mail(EXAMPLE.read_bytes())
    text = " ".join(report.reasons)
    assert report.verdict == "wysokie ryzyko"
    for part in ("markę inpost", "formularz.example", "SPF, DMARC", "pośpiech", "Podejrzane linki: 1"):
        assert part in text
    assert [link.score >= 25 for link in report.links] == [True, False]


def test_normal_message_is_clean():
    headers = "From: Allegro <info@allegro.pl>\r\nAuthentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\r\n"
    report = analyze_mail(mail(headers, '<a href="https://allegro.pl/zamowienia">allegro.pl</a>', "text/html"))
    assert (report.score, report.reasons) == (0, [])


def test_link_text_with_other_domain():
    body = '<a href="https://strona.example/x"><b>https://mbank.pl</b>/login</a>'
    link = analyze_mail(mail("From: a@b.example\r\n", body, "text/html")).links[0]
    assert "Tekst linku pokazuje mbank.pl" in link.reasons[-1]


def test_sender_name_with_fake_address():
    report = analyze_mail(mail('From: "biuro@mbank.pl" <x@inny.example>\r\n'))
    assert "prawdziwa domena to inny.example" in " ".join(report.reasons)


def test_links_in_plain_text():
    links = analyze_mail(mail(body="Zobacz https://bit.ly/abc. Albo https://bit.ly/abc")).links
    assert [link.url for link in links] == ["https://bit.ly/abc"]


def test_dangerous_attachment():
    raw = (
        b'From: a@b.example\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="x"\r\n\r\n--x\r\n'
        b"Content-Type: text/plain\r\n\r\nFaktura\r\n--x\r\nContent-Type: application/octet-stream\r\n"
        b'Content-Disposition: attachment; filename="faktura.pdf.exe"\r\n\r\nMZ\r\n--x--\r\n'
    )
    assert analyze_mail(raw).reasons == ["Niebezpieczny załącznik: faktura.pdf.exe"]


def test_broken_message_does_not_crash():
    for raw in (
        b"",
        b"\xff\xfe\x00",
        b"Content-Type: text/html; charset=nie-ma\r\n\r\n<a href='http://a.pl'>x",
        b"From: <<>>\r\n\r\n",
    ):
        analyze_mail(raw)


def test_command_line(tmp_path, capsys):
    assert main(["--mail", str(EXAMPLE)]) == 1
    assert "wysokie ryzyko" in capsys.readouterr().out
    links = tmp_path / "linki.txt"
    links.write_text("https://allegro.pl\n\nhttps://wp.pl\n", encoding="utf-8")
    assert main(["--file", str(links)]) == 0
    assert main(["--mail", str(tmp_path / "brak.eml")]) == 2
