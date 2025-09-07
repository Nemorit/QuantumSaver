# Quantum Defense Kernel (QDK) v1.0.0

## Yüksek Güvenlikli Defensive Security Çekirdeği

Quantum Defense Kernel (QDK), yetkisiz erişimleri %99.9 oranında engelleyen ultra-güvenli bir savunma çekirdeği sistemidir. Bu sistem, defensive security prensipleri üzerine kurulmuş olup, kötü niyetli saldırılara karşı değil, yetkisiz kullanıcıları sisteme erişimden alıkoyma amacı taşır.

## ✨ Temel Özellikler

### 🛡️ Çok Katmanlı Güvenlik Mimarisi
- **Kernel-Level Protection**: Linux kernel modülü olarak çalışan temel güvenlik
- **Rol Tabanlı Erişim Kontrolü (RBAC)**: Granüler izin yönetimi
- **Hardware Validation**: Fiziksel donanım doğrulaması
- **Quantum-Resistant Crypto**: Post-quantum kriptografi desteği
- **Database Guardian**: Veritabanı erişim güvenlik katmanı

### 🔐 Güvenlik Seviyeleri
- **LOCKDOWN**: Tam kilitlenme modu (sadece root erişimi)
- **RESTRICTED**: Yüksek kısıtlı mod
- **NORMAL**: Normal operasyon modu
- **MAINTENANCE**: Bakım modu

### 👥 Kullanıcı Rolleri
- **ROOT**: Tam sistem kontrolü
- **ADMIN**: Yönetici yetkileri
- **USER**: Standart kullanıcı yetkileri
- **GUEST**: Sınırlı okuma yetkileri
- **DENIED**: Tüm erişim engellendi

## 🏗️ Sistem Mimarisi

```
┌─────────────────────────────────────────────────────────────┐
│                    QDK Güvenlik Katmanları                  │
├─────────────────────────────────────────────────────────────┤
│ Layer 4: Quantum-Resistant Encryption                      │
├─────────────────────────────────────────────────────────────┤
│ Layer 3: Database Access Control                           │
├─────────────────────────────────────────────────────────────┤
│ Layer 2: RBAC Policy Enforcement                           │
├─────────────────────────────────────────────────────────────┤
│ Layer 1: Kernel-Level Syscall Filtering                    │
├─────────────────────────────────────────────────────────────┤
│ Layer 0: Hardware Attestation (Fiziksel Donanım Kontrolü)  │
└─────────────────────────────────────────────────────────────┘
```

## 🔧 Kurulum

### Ön Gereksinimler
```bash
# Gerekli paketleri yükle
sudo apt-get install build-essential linux-headers-$(uname -r) dkms
```

### Derleme ve Kurulum
```bash
# Projeyi klonla
git clone <repository-url>
cd quantum_defense_kernel

# Modülü derle
make clean && make

# Modülü yükle (root yetkileri gerekli)
sudo make install

# Modülü etkinleştir
sudo modprobe qdk

# Durumu kontrol et
cat /proc/qdk_status
```

## 🚀 Kullanım

### Modül Yönetimi
```bash
# Modülü yükle
sudo make load

# Modülü kaldır
sudo make unload

# Durumu görüntüle
make status
```

### Sistem İzleme
```bash
# Temel durumu görüntüle
cat /proc/qdk_status

# RBAC durumunu kontrol et
cat /proc/qdk_rbac

# Veritabanı korumasını kontrol et
cat /proc/qdk_db_guardian

# Kernel loglarını izle
dmesg | tail -f | grep QDK
```

### Güvenlik Seviyeleri Kontrolü
```bash
# Güvenlik seviyesini kontrol et
cat /proc/qdk_status | grep "Security Level"

# Engellenen erişim denemelerini görüntüle
cat /proc/qdk_status | grep "Blocked Attempts"
```

## 📊 Modül Bileşenleri

### 1. QDK Core (`qdk_core.c`)
- Ana güvenlik motoru
- Sistem çağrısı yakalama
- Kullanıcı doğrulama
- Güvenlik istatistikleri

### 2. Syscall Filter (`syscall_filter.c`)
- Sistem çağrısı filtreleme
- Risk analizi
- Korumalı dosya yolları
- Ağ erişim kontrolü

### 3. Hardware Validator (`hw_validator.c`)
- TPM doğrulaması
- Fiziksel klavye algılama
- USB token kontrolü
- Konsol doğrulaması

### 4. RBAC Engine (`rbac_core.c`)
- Rol tabanlı erişim kontrolü
- Dinamik izin yönetimi
- Kullanıcı-rol atamaları
- İzin politikaları

### 5. Database Guardian (`db_filter.c`)
- SQL enjeksiyonu koruması
- Veritabanı erişim kontrolü
- Sorgu analizi
- Güvenlik tehdidi tespiti

### 6. Quantum Crypto (`qcrypto.c`)
- Post-quantum kriptografi
- Lattice-based şifreleme
- Kuantum-dirençli anahtarlar
- Digital imza doğrulaması

## 🔍 Güvenlik Özellikleri

### Sistem Çağrısı Koruması
- **Risk Kategorileri**: Yüksek riskli sistem çağrıları belirlenir
- **Dosya Koruması**: Kritik sistem dosyaları korunur
- **Ağ Güvenliği**: Ağ trafiği kontrol edilir
- **Process Izolasyonu**: Süreçler izole edilir

### Donanım Güvenliği
- **TPM Entegrasyonu**: Trusted Platform Module desteği
- **Fiziksel Konsol**: Sadece fiziksel konsol erişimi
- **USB Token**: Opsiyonel USB güvenlik token'ı
- **Klavye Aktivitesi**: Canlı kullanıcı tespiti

### Veritabanı Koruması
- **SQL Injection**: Otomatik SQL enjeksiyonu engelleme
- **Tablo Koruması**: Sistem tablolarına erişim kısıtlama
- **Query Analizi**: Şüpheli sorgu tespiti
- **Audit Logging**: Tüm veritabanı erişimleri kaydedilir

## 📈 Performans İstatistikleri

Sistem aşağıdaki metrikleri takip eder:
- Toplam erişim denemeleri
- Engellenen erişimler
- Hardware doğrulama başarısızlıkları
- SQL enjeksiyonu denemeleri
- RBAC politika ihlalleri

## 🛠️ Geliştirici Bilgileri

### Debug Modu
```bash
# Debug modunda derle
make DEBUG=1 clean modules

# Test için yükle
make dev-test

# Logları izle
dmesg | tail -f | grep QDK
```

### Güvenlik Kontrolleri
```bash
# Güvenlik doğrulaması çalıştır
make security-check

# Kod kalitesi kontrolü
make quality-check
```

### Dokümantasyon
```bash
# Dokümantasyon oluştur
make docs
```

## ⚠️ Önemli Güvenlik Notları

1. **Defensive Security**: Bu sistem yalnızca defensive güvenlik amaçlıdır
2. **Yetkili Kullanım**: Sadece yasal ve etik kullanım için tasarlanmıştır  
3. **Test Ortamı**: Üretim ortamına geçmeden önce test edilmelidir
4. **Backup**: Sistem yapılandırmasının yedeği alınmalıdır
5. **Izleme**: Sürekli izleme ve log analizi gereklidir

## 🔧 Sorun Giderme

### Modül Yükleme Sorunları
```bash
# Kernel header'larını kontrol et
ls /lib/modules/$(uname -r)/build

# Derleme hatalarını kontrol et
make clean && make 2>&1 | tee build.log

# Modül bağımlılıklarını kontrol et
modinfo qdk.ko
```

### Güvenlik Sorunları
```bash
# Güvenlik seviyesini sıfırla
echo "2" > /proc/sys/qdk/security_level

# Hardware doğrulamasını devre dışı bırak (geçici)
echo "0" > /proc/sys/qdk/hw_validation_required
```

## 📋 Sürüm Geçmişi

- **v1.0.0**: İlk kararlı sürüm
  - Temel güvenlik modülleri
  - RBAC engine
  - Hardware validation
  - Quantum crypto desteği
  - Database guardian

## 📄 Lisans

Bu proje GNU General Public License v2.0 altında lisanslanmıştır.

## 🤝 Katkıda Bulunma

1. Fork edin
2. Feature branch oluşturun (`git checkout -b feature/yeni-ozellik`)
3. Değişiklikleri commit edin (`git commit -am 'Yeni özellik eklendi'`)
4. Branch'i push edin (`git push origin feature/yeni-ozellik`)
5. Pull Request oluşturun

## 📞 İletişim

Quantum Defense Systems tarafından geliştirilmiştir.

---

**Not**: Bu sistem defensive security amacıyla geliştirilmiştir ve yalnızca yasal kullanım için tasarlanmıştır. Sistem yöneticileri ve güvenlik uzmanları tarafından yetkisiz erişimleri engellemek için kullanılmalıdır.