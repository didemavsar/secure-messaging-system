# secure-messaging-system
Kriptoloji Dersi Güvenli Haberleşme Projesi (RSA, DH, ECC, Kyber ve Manuel AES ile Wireshark Analizi)

## Proje Özeti
Bu proje 1 sunucu ve 2 istemciden oluşan bir mesajlaşma ve dosya aktarım sistemidir. İstemciler birbirine doğrudan bağlanmaz; tüm trafik **İstemci -> Sunucu -> Diğer İstemci** şeklinde ilerler.

Desteklenen veri türleri:
- Klavyeden yazılan metin
- Bilgisayardaki klasörden seçilen PDF dosyası

Çalışma modları:
- **Güvensiz Mod (Mevcut):** Metin ve PDF dosyaları şifrelenmeden gönderilir; Wireshark üzerinden içerik açıkça okunur.
- **Güvenli Mod (Sonraki Aşama):** RSA-2048, Diffie-Hellman (2048-bit), ECC (ECDH) ve Kyber (ML-KEM-768) ile paylaşılan AES-128 anahtarı üzerinden şifreli iletişim ve manuel AES karşılaştırması.

## Klasör Yapısı

```text
secure-messaging-system/
├── server/
│   ├── config.py
│   ├── protocol.py
│   ├── storage.py
│   ├── relay_server.py
│   ├── main.py
│   └── received_files/
├── client/
├── crypto/
├── wireshark/
├── report/
├── tests/
│   └── test_insecure_server.py
├── .gitignore
└── README.md
```

## Bilgisayar Dağılımı ve Ağ Bilgileri
Sistem aynı ağda en az 2 bilgisayarda çalıştırılır:

- **Bilgisayar 1 (Sunucu):** `server/main.py` çalıştırılır (`0.0.0.0:5555` üzerinden dinler).
- **Bilgisayar 2 (İstemciler):** `client1` ve `client2` uygulamaları Bilgisayar 1'in yerel IPv4 adresine ve `5555` TCP portuna bağlanır (isteğe bağlı olarak `client2` 3. bir bilgisayarda da çalıştırılabilir).

## Kurulum ve Çalıştırma

### Gereksinimler
- Python 3.10 veya üzeri (Güvensiz Mod sunucu yalnızca standart kütüphane kullanır)
- Wireshark

### Sunucuyu Başlatma (Bilgisayar 1)
```bash
git clone https://github.com/didemavsar/secure-messaging-system.git
cd secure-messaging-system
python -m server.main --host 0.0.0.0 --port 5555 --mode insecure
```

Bilgisayar 1'in yerel IP adresini görmek için Windows'ta `ipconfig`, Linux/macOS'ta `ip a` komutu kullanılır. Windows Güvenlik Duvarı engellerse TCP `5555` portuna izin verilmelidir:
```powershell
New-NetFirewallRule -DisplayName "SecureMessagingServer-5555" -Direction Inbound -Protocol TCP -LocalPort 5555 -Action Allow
```

### Testleri Çalıştırma
```bash
python -m unittest discover -s tests -v
```

### Wireshark Filtresi
```text
tcp.port == 5555
```

## Paket / Mesaj Formatı (Güvensiz Mod)
Wireshark'ta metin ve PDF içeriğinin (`%PDF-...`) doğrudan okunabilmesi için veriler Base64'e çevrilmeden ham byte olarak taşınır. Her TCP çerçevesi şu yapıdadır:

```text
<UTF-8 JSON BAŞLIK>\n<HAM VERİ (size byte)>
```

Mesaj tipleri:
- `REGISTER`: `{"type":"REGISTER","client_id":"client1","size":0}`
- `TEXT`: Başlıkta `"type":"TEXT"`, `"sender"`, `"target"`, `"size"`; gövdede UTF-8 metin.
- `FILE_START` / `FILE_CHUNK` / `FILE_END`: PDF dosyasını parçalı (`filename`, `total_size`, `chunk_index`, ham PDF byte'ları, `sha256`) gönderir. Tek parça küçük PDF'ler için `PDF` tipi de desteklenir.
- `LIST_CLIENTS` / `PING`: Bağlı istemcileri listeleme ve bağlantı kontrolü.
- `ACK` / `ERROR`: Sunucunun göndericiye döndüğü onay ve hata mesajları.

## Görev Dağılımı

| Üye | Görev | Klasör |
| :--- | :--- | :--- |
| Didem Avşar | Sunucu tarafı (TCP röle sunucusu, dosya kaydı, protokol yönetimi) | `server/` |
| Grup Üyesi 2 | İstemci tarafı (`client1`, `client2`, metin ve PDF gönderimi/alımı) | `client/` |
| Grup Üyesi 3 | Kripto modülleri (Manuel AES, RSA, DH, ECDH, Kyber), Wireshark ve rapor | `crypto/`, `wireshark/`, `report/` |
