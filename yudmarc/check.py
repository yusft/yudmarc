"""Bir alan adının SPF, DMARC, DKIM, MTA-STS ve TLS-RPT kayıtlarını denetler.

`resolve(ad, tür) -> list[str]` dışarıdan verilir; testlerde sahte çözümleyici kullanılır.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field, asdict
from typing import Callable

Resolver = Callable[[str, str], list[str]]

_POINTS = {"high": 30, "medium": 15, "low": 5, "info": 0}
# Seçici bilinmeden DKIM aranamaz; bunlar en yaygın olanlar.
SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "mail",
             "s1", "s2", "dkim", "smtp", "mandrill", "zoho", "protonmail"]
# SPF'de DNS sorgusu harcayan mekanizmalar (RFC 7208 sınırı: 10).
_LOOKUP = re.compile(r"^[+\-~?]?(include:|a\b|a:|a/|mx\b|mx:|mx/|ptr|exists:|redirect=)", re.I)


@dataclass
class Finding:
    area: str
    severity: str
    title: str
    detail: str = ""


@dataclass
class Report:
    domain: str
    records: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    def add(self, area, severity, title, detail=""):
        self.findings.append(Finding(area, severity, title, detail))

    @property
    def score(self) -> int:
        """Risk puanı: 0 iyi, 100 kötü."""
        return min(100, sum(_POINTS[f.severity] for f in self.findings))

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s < 10 else "B" if s < 25 else "C" if s < 45 else "D" if s < 70 else "F"

    def to_dict(self) -> dict:
        return {"domain": self.domain, "score": self.score, "grade": self.grade,
                "records": self.records, "findings": [asdict(f) for f in self.findings]}


def _spf_records(resolve: Resolver, domain: str) -> list[str]:
    return [r for r in resolve(domain, "TXT") if r.lower().startswith("v=spf1")]


def _count_lookups(resolve: Resolver, domain: str, seen: set[str], depth: int = 0) -> int:
    """SPF'nin toplam DNS sorgu sayısı; include ve redirect hedeflerine iner."""
    if depth > 10 or domain in seen:
        return 0
    seen.add(domain)
    recs = _spf_records(resolve, domain)
    if not recs:
        return 0
    total = 0
    for term in recs[0].split()[1:]:
        if _LOOKUP.match(term):
            total += 1
            m = re.match(r"^[+\-~?]?(?:include:|redirect=)(\S+)", term, re.I)
            if m:
                total += _count_lookups(resolve, m.group(1).lower(), seen, depth + 1)
    return total


def check_spf(resolve: Resolver, domain: str, r: Report) -> None:
    recs = _spf_records(resolve, domain)
    r.records["spf"] = recs
    if not recs:
        r.add("SPF", "high", "SPF kaydı yok",
              "Herkes bu alan adı adına posta gönderebilir. Örn: v=spf1 include:... -all")
        return
    if len(recs) > 1:
        r.add("SPF", "high", "Birden fazla SPF kaydı", "RFC 7208'e göre permerror: SPF hiç çalışmaz.")
    terms = recs[0].lower().split()
    all_term = next((t for t in terms if t.lstrip("+-~?") == "all"), None)
    if all_term in ("all", "+all"):
        r.add("SPF", "high", "SPF +all", "Tüm sunuculara izin veriyor; SPF anlamsız.")
    elif all_term == "?all":
        r.add("SPF", "medium", "SPF ?all (nötr)", "Yetkisiz sunucular reddedilmiyor.")
    elif all_term == "~all":
        r.add("SPF", "low", "SPF ~all (softfail)", "DMARC reject ile birlikte yeterli; tek başına zayıf.")
    elif all_term is None and not any(t.startswith("redirect=") for t in terms):
        r.add("SPF", "medium", "SPF 'all' ile bitmiyor", "Eşleşmeyen sunucular için karar yok.")
    if any(t.lstrip("+-~?").startswith("ptr") for t in terms):
        r.add("SPF", "low", "SPF ptr kullanıyor", "ptr mekanizması kullanımdan kaldırıldı (RFC 7208).")
    n = _count_lookups(resolve, domain, set())
    r.records["spf_lookups"] = n
    if n > 10:
        r.add("SPF", "high", f"SPF {n} DNS sorgusu yapıyor", "Sınır 10; aşınca permerror olur.")


def _tags(record: str) -> dict[str, str]:
    out = {}
    for part in record.split(";"):
        k, _, v = part.strip().partition("=")
        if k:
            out[k.strip().lower()] = v.strip()
    return out


def check_dmarc(resolve: Resolver, domain: str, r: Report) -> None:
    recs = [x for x in resolve(f"_dmarc.{domain}", "TXT") if x.lower().startswith("v=dmarc1")]
    r.records["dmarc"] = recs
    if not recs:
        r.add("DMARC", "high", "DMARC kaydı yok",
              "Sahte gönderen kontrolsüz. Örn: _dmarc TXT \"v=DMARC1; p=quarantine; rua=mailto:...\"")
        return
    if len(recs) > 1:
        r.add("DMARC", "high", "Birden fazla DMARC kaydı", "Alıcılar DMARC'ı yok sayar.")
    t = _tags(recs[0])
    p = t.get("p", "").lower()
    if p not in ("none", "quarantine", "reject"):
        r.add("DMARC", "high", "DMARC p etiketi geçersiz/eksik", f"p={p or '(yok)'}")
    elif p == "none":
        r.add("DMARC", "medium", "DMARC p=none", "Yalnızca izliyor; sahte postayı engellemiyor.")
    sp = t.get("sp", "").lower()
    if p in ("quarantine", "reject") and sp == "none":
        r.add("DMARC", "low", "Alt alan adları korumasız (sp=none)", "Sahte alt alan adından posta geçer.")
    if t.get("pct", "100") != "100":
        r.add("DMARC", "low", f"DMARC pct={t['pct']}", "Politika postaların yalnız bir kısmına uygulanıyor.")
    if "rua" not in t:
        r.add("DMARC", "low", "DMARC raporu (rua) yok", "Kimin adına sahte posta gönderildiğini göremezsin.")


def check_dkim(resolve: Resolver, domain: str, r: Report, selectors: list[str]) -> None:
    found = {}
    for sel in selectors:
        recs = [x for x in resolve(f"{sel}._domainkey.{domain}", "TXT") if "p=" in x]
        if recs:
            found[sel] = recs[0]
    r.records["dkim"] = found
    if not found:
        r.add("DKIM", "low", "Yaygın seçicilerde DKIM bulunamadı",
              "Seçici farklı olabilir; --selector ile belirt.")
        return
    # Her seçici aynı kaydı dönüyorsa bu bir joker (*._domainkey) kayıttır; bir kez değerlendir.
    if len(found) > 1 and len(set(found.values())) == 1:
        found = {"*": next(iter(found.values()))}
        r.records["dkim"] = found
    for sel, rec in found.items():
        key = _tags(rec).get("p", "")
        if not key:
            r.add("DKIM", "info", f"DKIM anahtarı iptal edilmiş ({sel})",
                  "p= boş: bu seçiciyle imza geçmez. Posta göndermeyen alan adı için doğrudur.")
            continue
        try:
            der = base64.b64decode(key + "=" * (-len(key) % 4))
        except ValueError:
            r.add("DKIM", "medium", f"DKIM anahtarı okunamadı ({sel})")
            continue
        # RSA-1024 açık anahtarı DER ~162 bayt, RSA-2048 ~294 bayt.
        if _tags(rec).get("k", "rsa") == "rsa" and len(der) < 200:
            r.add("DKIM", "medium", f"Zayıf DKIM anahtarı ({sel})", "1024 bit veya daha kısa; 2048 kullan.")


def check_transport(resolve: Resolver, domain: str, r: Report) -> None:
    sts = [x for x in resolve(f"_mta-sts.{domain}", "TXT") if x.lower().startswith("v=stsv1")]
    rpt = [x for x in resolve(f"_smtp._tls.{domain}", "TXT") if x.lower().startswith("v=tlsrptv1")]
    r.records["mta_sts"], r.records["tls_rpt"] = sts, rpt
    if not sts:
        r.add("MTA-STS", "low", "MTA-STS yok", "Gelen posta TLS'siz düşürülebilir (downgrade).")
    if not rpt:
        r.add("TLS-RPT", "low", "TLS-RPT yok", "TLS teslim hatalarından haberin olmaz.")


def audit(domain: str, resolve: Resolver, selectors: list[str] | None = None) -> Report:
    domain = domain.strip().lower().rstrip(".")
    r = Report(domain)
    raw_mx = resolve(domain, "MX")
    # "0 ." null MX (RFC 7505): alan adı açıkça posta kabul etmiyor.
    r.records["mx"] = [m for m in raw_mx if m not in ("", ".")]
    check_spf(resolve, domain, r)
    check_dmarc(resolve, domain, r)
    check_dkim(resolve, domain, r, selectors or SELECTORS)
    if r.records["mx"]:
        check_transport(resolve, domain, r)
        return r

    why = "null MX ile posta kabul etmediğini bildiriyor" if raw_mx else "MX kaydı yok"
    r.add("MX", "info", "Posta almayan alan adı", f"Alan adı {why}.")
    spf = r.records["spf"]
    if spf and not spf[0].lower().split()[-1] == "-all":
        r.add("SPF", "medium", "Posta göndermeyen alan adında SPF -all değil",
              "Önerilen tek kayıt: v=spf1 -all")
    dmarc = r.records["dmarc"]
    if dmarc and _tags(dmarc[0]).get("p", "").lower() != "reject":
        r.add("DMARC", "medium", "Posta göndermeyen alan adında DMARC reject değil",
              "Önerilen: v=DMARC1; p=reject")
    return r
