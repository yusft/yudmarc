# yudmarc

Bir alan adının e-posta güvenliği ayarlarını kontrol eder ve A–F arası not verir. Başkalarının senin alan adın adına sahte e-posta gönderip gönderemeyeceğini gösterir.

## Özellikler

- SPF: eksik kayıt, `+all` / `~all`, 10 DNS sorgusu sınırı
- DMARC: eksik kayıt, `p=none`, rapor adresi
- DKIM: yaygın seçicilerde anahtar ve anahtar uzunluğu
- MTA-STS ve TLS-RPT
- Kendi DNS istemcisi var, ek paket gerekmez

## Kurulum

Python 3.10 veya üstü gerekir. Harici paket kullanmaz.

```bash
git clone https://github.com/yusft/yudmarc.git
cd yudmarc
```

## Kullanım

```bash
python -m yudmarc ornek.com
python -m yudmarc ornek.com --selector s2024
python -m yudmarc ornek.com --dns 8.8.8.8 --json
```

Örnek çıktı:

```
example.com  ->  not A  (risk 5/100)
SPF  : v=spf1 -all
DMARC: v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
```

## Test

```bash
pip install pytest
python -m pytest
```

Testler internete çıkmaz.

## Sorumluluk Reddi

Bu araç eğitim ve savunma amaçlı geliştirilmiştir. Yalnızca sahibi olduğun ya da test etmek için açık izin aldığın sistemlerde kullan. Aracın kullanımından doğan tüm sorumluluk kullanıcıya aittir; geliştirici, yanlış kullanım veya ortaya çıkabilecek herhangi bir zarardan sorumlu tutulamaz.

## Lisans

MIT
