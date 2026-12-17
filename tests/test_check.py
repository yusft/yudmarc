from yudmarc import audit
from yudmarc.dns import _read_name

# 2048 bitlik RSA açık anahtarının DER uzunluğu (~294 bayt) kadar sahte veri.
STRONG_KEY = "A" * 392
WEAK_KEY = "A" * 216  # ~162 bayt -> 1024 bit


def fake(records):
    return lambda name, qtype: records.get((name, qtype), [])


GOOD = {
    ("iyi.com", "MX"): ["mx.iyi.com"],
    ("iyi.com", "TXT"): ["v=spf1 include:_spf.iyi.com -all"],
    ("_spf.iyi.com", "TXT"): ["v=spf1 ip4:203.0.113.0/24 -all"],
    ("_dmarc.iyi.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:dmarc@iyi.com"],
    ("selector1._domainkey.iyi.com", "TXT"): [f"v=DKIM1; k=rsa; p={STRONG_KEY}"],
    ("_mta-sts.iyi.com", "TXT"): ["v=STSv1; id=1"],
    ("_smtp._tls.iyi.com", "TXT"): ["v=TLSRPTv1; rua=mailto:tls@iyi.com"],
}


def _titles(r):
    return " | ".join(f.title for f in r.findings)


def test_iyi_alan_adi_A():
    r = audit("iyi.com", fake(GOOD))
    assert r.grade == "A", _titles(r)
    assert r.records["spf_lookups"] == 1


def test_kayit_yok_F():
    r = audit("bos.com", fake({("bos.com", "MX"): ["mx.bos.com"]}))
    assert r.grade in ("D", "F")
    assert "SPF kaydı yok" in _titles(r) and "DMARC kaydı yok" in _titles(r)


def test_zayif_yapilandirma():
    recs = {
        ("zayif.com", "MX"): ["mx.zayif.com"],
        ("zayif.com", "TXT"): ["v=spf1 +all", "v=spf1 -all"],
        ("_dmarc.zayif.com", "TXT"): ["v=DMARC1; p=none"],
        ("k1._domainkey.zayif.com", "TXT"): [f"v=DKIM1; p={WEAK_KEY}"],
    }
    t = _titles(audit("zayif.com", fake(recs)))
    for beklenen in ("Birden fazla SPF", "SPF +all", "DMARC p=none", "rua", "Zayıf DKIM"):
        assert beklenen in t, beklenen


def test_spf_sorgu_siniri():
    recs = {("cok.com", "MX"): ["mx"], ("cok.com", "TXT"):
            ["v=spf1 " + " ".join(f"include:i{n}.com" for n in range(11)) + " -all"]}
    r = audit("cok.com", fake(recs))
    assert r.records["spf_lookups"] == 11
    assert "11 DNS sorgusu" in _titles(r)


def test_spf_include_dongusu_sonsuz_degil():
    recs = {("a.com", "TXT"): ["v=spf1 include:b.com -all"],
            ("b.com", "TXT"): ["v=spf1 include:a.com -all"]}
    assert audit("a.com", fake(recs)).records["spf_lookups"] == 2


def test_dns_isim_sikistirma():
    # 12 bayt başlık + "iyi.com" + ofset 12'ye işaretçi
    buf = b"\0" * 12 + b"\x03iyi\x03com\x00" + b"\x03www\xc0\x0c"
    assert _read_name(buf, 12) == ("iyi.com", 21)
    assert _read_name(buf, 21) == ("www.iyi.com", 27)


def test_null_mx_ve_joker_dkim():
    # example.com tarzı: posta almıyor, her seçici iptal edilmiş tek joker kayıt dönüyor.
    recs = {("np.com", "MX"): [""], ("np.com", "TXT"): ["v=spf1 -all"],
            ("_dmarc.np.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@np.com"]}
    for sel in ("default", "google", "k1"):
        recs[(f"{sel}._domainkey.np.com", "TXT")] = ["v=DKIM1; p="]
    r = audit("np.com", fake(recs), ["default", "google", "k1"])
    assert r.records["mx"] == []
    assert list(r.records["dkim"]) == ["*"]
    assert r.grade == "A", _titles(r)
