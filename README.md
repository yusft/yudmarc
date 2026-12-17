# yudmarc

Bir alan adının e-posta güvenliği kayıtlarını DNS'ten okur ve sahte gönderene (spoofing) ne kadar açık olduğunu notlar (A–F).

Bağımlılık yok: DNS sorgularını Python standart kütüphanesiyle yazılmış küçük bir istemci yapar (UDP, yanıt kesilirse TCP).

## Ne kontrol eder

- **SPF:** kayıt var mı, birden fazla mı, `+all` / `?all` / `~all`, `ptr` kullanımı, toplam DNS sorgu sayısı (include'lara inerek; sınır 10).
- **DMARC:** kayıt var mı, `p=none`, geçersiz `p`, `sp=none`, `pct<100`, rapor adresi (`rua`) yok mu.
- **DKIM:** yaygın seçicilerde anahtar var mı, iptal edilmiş mi, 1024 bit veya daha kısa mı. Joker (`*._domainkey`) kaydı tek sefer değerlendirilir.
- **MTA-STS / TLS-RPT:** posta alan alan adlarında TLS zorlaması ve raporlama var mı.
- **Posta almayan alan adı:** MX yoksa ya da null MX (`0 .`) varsa `v=spf1 -all` ve `p=reject` bekler.

## Kullanım

```bash
python -m yudmarc ornek.com
python -m yudmarc ornek.com --selector s2024 --selector google
python -m yudmarc ornek.com --dns 8.8.8.8 --json
```

Örnek çıktı:

```
example.com  ->  not A  (risk 5/100)
MX   : (yok)
SPF  : v=spf1 -all
DMARC: v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
...
```

## Test

Testler sahte bir çözümleyiciyle çalışır, internete çıkmaz.

```bash
pip install pytest
python -m pytest
```

## Yapı

```
yudmarc/
  dns.py     bağımlılıksız TXT/MX istemcisi (isim sıkıştırma, TCP yedeği)
  check.py   SPF, DMARC, DKIM, MTA-STS, TLS-RPT kontrolleri ve not
  cli.py     komut satırı
tests/       pytest (sahte DNS)
```

## Sınırlar

DKIM seçicisini DNS'ten bulmanın yolu yok; yalnızca yaygın seçicileri dener, gerisi için `--selector` ver. Anahtar boyutu DER uzunluğundan tahmin edilir. MTA-STS politika dosyasını (`https://mta-sts.alanadi/.well-known/...`) indirip doğrulamaz, yalnızca DNS kaydına bakar.

## Lisans

MIT
