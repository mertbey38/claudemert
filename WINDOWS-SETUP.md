# Shannon - Windows Kurulum ve Kullanim Kilavuzu

## Gereksinimler

1. **Docker Desktop for Windows**
   - https://www.docker.com/products/docker-desktop/ adresinden indir
   - Kurulum sirasinda "Use WSL 2 instead of Hyper-V" secenegini isaretleyin
   - Kurulumdan sonra bilgisayari yeniden baslatin
   - Docker Desktop'i acin ve calistigini dogrulayin

2. **Git for Windows**
   - https://git-scm.com/download/win adresinden indir
   - Kurulum sirasinda "Git Bash" secenegini isaretleyin
   - PATH'e eklenmesini saglayin

3. **WSL 2 (Windows Subsystem for Linux)** - Onerilen
   - PowerShell'i yonetici olarak acin:
   ```powershell
   wsl --install
   ```
   - Bilgisayari yeniden baslatin
   - Ubuntu terminali acilacak, kullanici adi ve sifre belirleyin

## Kurulum

### Yontem 1: Git Bash ile (En Basit)

1. Shannon'u indirin ve cikartin:
   ```bash
   # Git Bash acin (Baslat menusu > Git Bash)
   cd /c/Users/KullaniciAdi/Desktop
   git clone <repo-url> shannon
   cd shannon
   ```

2. `.env` dosyasini olusturun:
   ```bash
   cp .env.example .env
   ```

3. `.env` dosyasini duzenleyin (Notepad ile):
   ```bash
   notepad .env
   ```

   Asagidaki satiri kendi API anahtarinizla degistirin:
   ```
   ANTHROPIC_API_KEY=sk-ant-api03-XXXXXXXXXXXX
   ```

4. `domains.txt` dosyasini duzenleyin:
   ```bash
   notepad domains.txt
   ```

   Taramak istediginiz domainleri ekleyin:
   ```
   https://hedef1.com
   https://hedef2.com
   api.hedef3.com
   ```

5. Taramayi baslatin:
   ```bash
   # Tek bir domain icin:
   ./shannon start URL=https://hedef.com

   # domains.txt'deki tum domainler icin:
   ./shannon scan
   ```

### Yontem 2: WSL 2 ile (Onerilen - Daha Stabil)

1. WSL Ubuntu terminali acin
2. Dosyalari kopyalayin:
   ```bash
   cd ~
   git clone <repo-url> shannon
   cd shannon
   ```

3. `.env` ve `domains.txt` dosyalarini duzenleyin:
   ```bash
   cp .env.example .env
   nano .env    # ANTHROPIC_API_KEY degerini girin
   nano domains.txt  # Domainleri ekleyin
   ```

4. Docker Desktop'un WSL 2 entegrasyonunun acik oldugundan emin olun:
   - Docker Desktop > Settings > Resources > WSL Integration
   - Ubuntu dagitimini etkinlestirin

5. Taramayi baslatin:
   ```bash
   ./shannon scan
   ```

### Yontem 3: PowerShell ile

1. PowerShell'i acin:
   ```powershell
   cd C:\Users\KullaniciAdi\Desktop\shannon
   ```

2. `.env` dosyasini olusturun:
   ```powershell
   copy .env.example .env
   notepad .env
   ```

3. Git Bash ile script'i calistirin:
   ```powershell
   # PowerShell'de bash script dogrudan calismaz
   # Git Bash kullanin:
   & "C:\Program Files\Git\bin\bash.exe" -c "./shannon scan"
   ```

   Veya alternatif olarak:
   ```powershell
   docker compose up -d --build
   docker compose exec -T worker node dist/temporal/client.js "https://hedef.com" "/repos/workspace"
   ```

## Kullanim Komutlari

```bash
# Tum domainleri tara (domains.txt'den okur)
./shannon scan

# Tek domain tara
./shannon start URL=https://hedef.com

# Yapilandirma dosyasi ile tara
./shannon start URL=https://hedef.com CONFIG=./configs/example-config.yaml

# Calisma alanlarini listele
./shannon workspaces

# Belirli bir taramanin loglarini izle
./shannon logs ID=hedef-com_shannon-1234567890

# Tum konteynerlari durdur
./shannon stop

# Tum verileri temizleyerek durdur
./shannon stop CLEAN=true
```

## Cikti Dosyalari

Tarama tamamlandiginda asagidaki dosyalar olusturulur:

- `audit-logs/<workspace>/` - Tarama kayitlari
- `repos/<domain>/deliverables/output.txt` - Metin bazli ozet rapor
- `repos/<domain>/deliverables/report.html` - HTML formatinda detayli rapor
- `repos/<domain>/deliverables/comprehensive_security_assessment_report.md` - Tam Markdown rapor

## Izleme

Tarama surecini izlemek icin tarayicinizda asagidaki adresi acin:
```
http://localhost:8233
```

## Sorun Giderme

### Docker baslatilamiyor
- Docker Desktop'in calistigindan emin olun
- Sistem tepsisindeki Docker ikonunu kontrol edin
- Yeniden baslatin: Docker Desktop > Restart

### Permission denied hatasi
Git Bash'de:
```bash
chmod +x shannon
```

### Port cakismasi
8233 portu kullaniliyorsa:
```bash
# Hangi islem portu kullaniyor kontrol edin
netstat -ano | findstr :8233
# O islemi sonlandirin veya docker-compose.yml'de portu degistirin
```

### WSL'de Docker bulunamiyor
- Docker Desktop > Settings > Resources > WSL Integration
- Ubuntu dagitimini etkinlestirin
- Docker Desktop'i yeniden baslatin

### API Key hatasi
- `.env` dosyasinda ANTHROPIC_API_KEY degerinin dogru oldugundan emin olun
- API anahtarinizin gecerli ve aktif oldugundan emin olun
- https://console.anthropic.com adresinden kontrol edin

### Yavas tarama
- Docker Desktop'a daha fazla bellek ayirin:
  Docker Desktop > Settings > Resources > Memory > 8GB+ onerilen
- CPU sinirini artirin: 4+ core onerilen
