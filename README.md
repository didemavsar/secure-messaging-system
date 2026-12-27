# secure-messaging-system
Kriptoloji Dersi Güvenli Haberleşme Projesi (RSA, DH, ECC, Kyber ve Manuel AES ile Wireshark Analizi)

## Proje Özeti
Bu proje 1 sunucu ve birden fazla istemciden oluşan bir mesajlaşma ve dosya aktarım sistemidir. İstemciler birbirine doğrudan bağlanmaz; tüm trafik **İstemci -> Sunucu -> Alıcı(lar)** şeklinde ilerler.

Desteklenen veri türleri ve özellikler:
- Klavyeden yazılan metin ve bilgisayardan seçilen PDF dosyası gönderimi
- Grup oluşturma, gruba kişi ekleme, yönetici atama (`SET_ADMIN`) ve grup içi metin/PDF mesajlaşma
- Sunucuda merkezi SQLite mesaj veritabanı: çevrim dışı kullanıcıya gelen mesajlar saklanır, kullanıcı bağlanınca son mesajlarla birlikte geri getirilir
- **Güvensiz Mod (`insecure`):** Metin ve PDF dosyaları şifrelenmeden gönderilir; Wireshark üzerinden içerik açıkça okunur.
- **Güvenli Mod (`secure`):** TLS bağlantısı, PBKDF2-HMAC-SHA256 parola saklama ile kayıt/giriş (`SIGN_UP`/`LOGIN`), RSA-2048, Diffie-Hellman (2048-bit), ECC (ECDH) ve Kyber (ML-KEM-768) ile istemci-sunucu arası AES-128 oturum anahtarı paylaşımı, manuel **AES-128-GCM** kimlik doğrulamalı şifreleme ve **Ed25519** dijital imza doğrulaması. Sunucu gelen şifreli veriyi çözer, işler/kaydeder ve alıcı istemcinin kendi oturum anahtarıyla yeniden şifreleyerek iletir.

## Klasör Yapısı

```text
secure-messaging-system/
├── server/
│   ├── config.py
│   ├── groups.py
│   ├── protocol.py
│   ├── security.py
│   ├── storage.py
│   ├── message_store.py
│   ├── relay_server.py
│   ├── tls.py
│   ├── users.py
│   ├── main.py
│   └── received_files/
├── client/
│   ├── connection.py
│   ├── direct.py
│   ├── file_manager.py
│   ├── group_chat.py
│   ├── gui.py
│   ├── main.py
│   ├── message_handler.py
│   ├── pdf_cards.py
│   ├── signing.py
│   ├── signup.py
│   ├── test_file_manager.py
│   └── test_gui.py
├── crypto/
│   ├── benchmark_kex.py
│   ├── key_exchange.py
│   ├── manual_aes.py
│   └── signatures.py
├── wireshark/
├── report/
├── tests/
│   ├── auth_helpers.py
│   ├── test_auth.py
│   ├── test_client_kex.py
│   ├── test_dual_mode.py
│   ├── test_groups.py
│   ├── test_insecure_server.py
│   ├── test_manual_aes.py
│   ├── test_message_store.py
│   ├── test_secure_server.py
│   └── test_signup.py
├── gui_test.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Bilgisayar Dağılımı ve Ağ Bilgileri
Sistem aynı ağda en az 2 bilgisayarda çalıştırılır:

- **Bilgisayar 1 (Sunucu):** `server/main.py` çalıştırılır (`0.0.0.0:5555` üzerinden dinler).
- **Bilgisayar 2 (İstemciler):** İstemciler Bilgisayar 1'in yerel IPv4 adresine ve `5555` TCP portuna bağlanır (isteğe bağlı olarak farklı bilgisayarlarda çalıştırılabilir).

## Kurulum ve Çalıştırma

### Gereksinimler
- Python 3.10 veya üzeri
- Wireshark
- Güvenli Mod paketleri:
  ```bash
  pip install -r requirements.txt
  ```

### TLS Sertifikası (bir kez)
Güvenli mod TLS kullanır. Sunucu bilgisayarında, istemcilerin bağlanacağı IP adresiyle sertifika oluşturulur:
```bash
python -m server.tls 192.168.1.20
```
Bu komut `server/server.crt` ve `server/server.key` dosyalarını oluşturur. `server.crt` dosyası istemci bilgisayarlarında da projenin `server/` klasörüne kopyalanmalıdır; `server.key` paylaşılmaz.

### Sunucuyu Başlatma (Bilgisayar 1)
```bash
python -m server.main --host 0.0.0.0 --port 5555
```

Varsayılan `--mode both` ile sunucu aynı portta iki modu birden kabul eder; **mod istemcinin giriş ekranında seçilir**:
- **Güvenli:** TLS bağlantısı, kullanıcı adı + şifre ile kayıt/giriş, anahtar dağıtımı ve AES-128 şifreleme.
- **Güvensiz demo:** Düz TCP, yalnızca kullanıcı adı; içerik Wireshark'ta okunur.

Sunucu bağlantının ilk baytından modu anlar (TLS el sıkışması `0x16`, protokol başlığı `{` ile başlar). Güvenli ve demo kullanıcıları ayrı tutulur: birbirlerini listede görmez ve birbirine mesaj gönderemez.

Tek modla çalıştırmak için:
```bash
python -m server.main --host 0.0.0.0 --port 5555 --mode secure
python -m server.main --host 0.0.0.0 --port 5555 --mode insecure
```

Windows Güvenlik Duvarı engellerse TCP `5555` portuna izin verilmelidir:
```powershell
New-NetFirewallRule -DisplayName "SecureMessagingServer-5555" -Direction Inbound -Protocol TCP -LocalPort 5555 -Action Allow
```

### İstemciyi Başlatma (Bilgisayar 2)
Grafik arayüz (PySide6):
```bash
python -m client.gui
```

Terminal istemcisi:
```bash
python -m client.main
```

### Testleri Çalıştırma
```bash
python -m unittest discover -s tests -v
python gui_test.py
```

Anahtar değişimi performans karşılaştırmasını (4 yöntem, 10 ölçüm ortalaması) çalıştırmak için:
```bash
python -m crypto.benchmark_kex
```

### Wireshark Filtresi
```text
tcp.port == 5555
```

## Paket / Mesaj Formatı
Her TCP çerçevesi şu yapıdadır:

```text
<UTF-8 JSON BAŞLIK>\n<HAM veya ŞİFRELİ PAYLOAD (size byte)>
```

### Birebir ve Kontrol Mesajları
- `SIGN_UP` / `LOGIN` / `LOGOUT`: Güvenli modda kullanıcı kaydı, parola doğrulamalı giriş ve oturum kapatma
- `REGISTER`: Güvensiz demo modunda kayıt (`{"type":"REGISTER","client_id":"client1","size":0}`)
- `LIST_CLIENTS` / `PING`: Bağlı istemci listesi ve bağlantı kontrolü
- `TEXT`: Birebir metin mesajı (`target`, gövdede metin)
- `FILE_START` / `FILE_CHUNK` / `FILE_END` / `PDF`: Birebir PDF dosya aktarımı
- `HISTORY`: Sunucu veritabanındaki mesaj geçmişini ister (bkz. Mesaj Veritabanı)
- `ACK` / `ERROR`: Sunucu onay ve hata yanıtları

### Grup Mesajları
- `CREATE_GROUP`: `{"type":"CREATE_GROUP","group_name":"Proje","size":0}` → Sunucu `group_id` üretir ve oluşturanı üye ekler.
- `SET_ADMIN`: Grup yöneticisi yetkisi atar veya kaldırır.
- `ADD_MEMBER`: `{"type":"ADD_MEMBER","group_id":"grp_1","member_id":"ayse","size":0}` → Üyeye `ACK`, gruba/eklenen kişiye `GROUP_NOTIFY` döner.
- `LIST_GROUPS`: Kullanıcının üyesi olduğu grupları listeler.
- `GROUP_TEXT`: `group_id` hedefleyerek grup içi metin gönderir.
- `GROUP_FILE_START` / `GROUP_FILE_CHUNK` / `GROUP_FILE_END` / `GROUP_PDF`: `group_id` hedefleyerek grup içi PDF gönderir.

### Mesaj Veritabanı (SQLite)
Sunucu metin mesajlarını `server/messages.sqlite3` dosyasında tutar (`--db` ile değiştirilebilir). PDF'ler bu veritabanına yazılmaz.

- Her mesaj, konuşmadaki her kullanıcı için ayrı bir satır olarak kaydedilir.
- Sınır **her sohbet için ayrı** uygulanır (birebir sohbet veya grup): her sohbette teslim edilmiş mesajlardan yalnızca **son 10** tanesi tutulur, daha eskileri silinir (`--history-limit`). 10'dan az mesajı olan sohbetin hepsi kalır; bir sohbetin silinmesi diğer sohbetleri etkilemez.
- Alıcı çevrim dışıyken gelen mesajların **hepsi** tutulur (10'dan fazla olsa bile). Hiç kayıt olmamış bir kullanıcıya gönderilen mesaj için `NO_TARGET_CLIENT` hatası döner.
- Kullanıcı bağlanıp `HISTORY` gönderdiğinde (güvenli modda anahtar değişiminden sonra) her sohbet için çevrim dışıyken gelen mesajların hepsi ve onlardan önceki son 10 mesaj gelir. Ardından bu mesajlar teslim edilmiş sayılır ve her sohbette yine yalnızca son 10 tanesi kalır.
- Yanıt, `ACK` başlığı (`action:"HISTORY"`, `count`, `unread`) ve gövdede `{"messages":[...]}` JSON'undan oluşur. Güvenli modda gövde, kullanıcının AES-128 anahtarıyla şifrelenir.
- Çevrim dışı alıcıya giden `TEXT`/`GROUP_TEXT` için `ACK` içinde `stored_for` listesi döner.

### Güvenli Mod Anahtar Değişimi ve Şifreleme
Anahtar değişimi TLS bağlantısı ve `LOGIN` kimlik doğrulaması tamamlandıktan sonra başlar:

1. İstemci → Sunucu: `{"type":"KEY_EXCHANGE_INIT","algorithm":"RSA-2048|DH-2048|ECDH|ML-KEM-768","size":0}`
2. Sunucu → İstemci: `KEY_EXCHANGE_CHALLENGE` (seçilen yöntemin açık anahtar/değerleri ve `keygen_ms`)
3. İstemci → Sunucu: `KEY_EXCHANGE_FINISH` (RSA'da `encrypted_key`, DH'da `client_public_y`, ECDH'da `client_public_pem`, Kyber'da `ciphertext`)
4. Sunucu → İstemci: `ACK` (`action:"KEY_EXCHANGE"`, `keygen_ms`, `exchange_ms`, `packet_bytes`)
5. Sonraki tüm veri çerçevelerinde başlıkta `"mode":"SECURE"`, `"nonce":"<base64 12-byte nonce>"` (en yüksek bit yön ayrımı, 95-bit tekrarsız sayaç ve replay koruması) ve `"tag":"<base64 16-byte GCM doğrulama etiketi>"` yer alır. `tag` dışındaki başlık alanları AAD olarak bağlanır ve gövde manuel **AES-128-GCM** ile şifrelenir. Ayrıca mesaj ve PDF bütünlüğü için **Ed25519** dijital imza kullanılır.

## Görev Dağılımı

| Üye | Görev | Klasör |
| :--- | :--- | :--- |
| Didem Avşar | TCP sunucusu, grup yönetimi, sunucuda anahtar değişimi, SQLite mesaj geçmişi ve tek portta çift mod | `server/` |
| Derya Yolcu | İstemci, PySide6 grafik arayüz, PDF aktarımı, TLS, manuel AES-128-GCM, Ed25519 dijital imza ve performans kayıtları | `client/`, `server/`, `crypto/` |
| Elif Öztürk (@elifneva) | Manuel AES-128 çekirdeği, anahtar değişimi (istemci + karşılaştırma aracı), üyelik/parola saklama, Wireshark analizi ve rapor | `crypto/`, `server/users.py`, `wireshark/`, `report/` |
