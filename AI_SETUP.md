# 🤖 Şifre Kasası - AI Güvenlik Analizi Kurulumu

## 📋 Gereksinimler

1. **Ollama** (LLM runtime - yerel AI modelleri çalıştırmak için)
2. **Python 3.7+** (AI server için)
3. **Tarayıcı** (modern - Fetch API desteği)

---

## 🚀 Kurulum Adımları

### Adım 1: Ollama Kurulumu

#### Windows:
1. https://ollama.ai adresine git
2. "Download for Windows" butonuna tıkla
3. Exe dosyasını çalıştır ve kurulumu tamamla
4. PowerShell aç ve şu komutları çalıştır:

```powershell
# Mistral modelini indir (önerilen - hızlı ve iyi)
ollama pull mistral
```

**Alternatif modeller:**
```powershell
ollama pull neural-chat      # Daha küçük, daha hızlı
ollama pull llama2           # Daha büyük, daha iyi kalite
```

5. Ollama otomatik arka planda çalışacak. API şu adreste erişilebilir:
   ```
   http://localhost:11434
   ```

### Adım 2: AI Server Başlatma

Proje klasöründe PowerShell/Terminal aç:

```powershell
python ai_server.py
```

Beklenen çıktı:
```
✅ AI Server çalışıyor: http://localhost:8001
   Ollama bağlantısı: http://localhost:11434/api/generate
   Ctrl+C ile durdur
```

**Sorun giderme:**
- **"Port 8001 zaten kullanımda"**: Başka bir terminal'de çalışıyor olabilir
  ```powershell
  netstat -ano | findstr :8001
  taskkill /PID <PID> /F
  ```

### Adım 3: Ana Server Başlatma

Yeni bir terminal aç:

```powershell
python -m http.server 8000
```

Beklenen çıktı:
```
Serving HTTP on 0.0.0.0 port 8000 (http://0.0.0.0:8000/) ...
```

---

## 🎯 Kullanım

1. http://127.0.0.1:8000/ aç
2. **Kayıt** sekmesine git
3. Şifre yazmaya başla
4. **"Güvenlik Değerlendirmesi"** bölümünde açılacak
5. **"🤖 AI ile"** butonuna tıkla
6. AI analizi yapılacak ve yorum eklenecek

### AI Yorumları:

**Örnek:**
```
✓ Yaygın şifre değildir - iyi seçim.
⚠️ Entropi çok düşük - şifre hızla kırılabilir.
🤖 AI Yorum: Şifrenizdeki sembol çeşitliliği iyi ama daha uzun yapabilirseniz daha güvenli olur.
📏 Şifrenizi 12+ karakter yapabilirseniz daha güvenli olur.
```

---

## ⚙️ Yapılandırma

### `ai_server.py` - Özelleştirme

**Model değişiklikleri:**
```python
"model": "mistral",  # Bu satırı değiştir
```

Ollama modelleri: mistral, neural-chat, llama2, etc.

**Timeout ayarı:**
```python
with urllib.request.urlopen(req, timeout=15) as response:
    # 15 saniyeyi değiştir
```

---

## 🔧 İleri Ayarlar

### Ollama Parametreleri

`ai_server.py`'de request parametreleri:
```python
{
    "model": "mistral",
    "prompt": prompt,
    "stream": False,           # True = streaming response
    "temperature": 0.3,        # 0-1: düşük = deterministic, yüksek = creative
    "top_p": 0.9,             # Nucleus sampling
    "top_k": 40,              # Token seçimi
    "num_predict": 100         # Max token sayısı
}
```

### CPU/GPU Hızlandırma

Ollama GPU desteğiyle çalışmak için NVIDIA CUDA driver gerekir.
Kurulunca Ollama otomatik GPU kullanır.

---

## 📊 İstatistikler

**Model Performansı (örnek):**
| Model | Boyut | Hız | Kalite |
|-------|-------|-----|--------|
| neural-chat | 4.1GB | ⚡⚡⚡ | ⭐⭐⭐ |
| mistral | 4.1GB | ⚡⚡⚡ | ⭐⭐⭐⭐ |
| llama2 | 3.8GB | ⚡⚡ | ⭐⭐⭐⭐⭐ |

---

## 🐛 Sorun Giderme

### "AI sunucusu kullanılamadı"
- Ollama çalışıyor mu? `ollama pull mistral` çalıştır
- AI server çalışıyor mu? `python ai_server.py` çalıştır
- Ports açık mı? `netstat -ano | findstr :11434` ve `netstat -ano | findstr :8001`

### "Çok yavaş"
- Daha küçük model yükle: `ollama pull neural-chat`
- GPU etkinleştir (NVIDIA kartı varsa)
- Temperature değerini artır

### "Çok kötü yanıtlar"
- Daha iyi model yükle: `ollama pull llama2`
- Prompt'u iyileştir (ai_server.py satır 68)
- Temperature'ı düşür (0.1-0.5 arası)

---

## 📝 Notlar

- **Gizlilik**: Tüm analiz yerel olarak yapılır - şifreler hiçbir yere gönderilmez
- **Hız**: İlk çalıştırmada model yükü nedeniyle yavaş olabilir
- **İnternet**: Çalışmak için internet gerekli değil (hepsi yerel)

---

## 🚀 Sonraki Adımlar

1. **Dashboard** - Tüm şifreler için AI analizi
2. **Batch analiz** - Eski şifreler için AI önerileri
3. **Özel modeller** - Domain-specific güvenlik modelleri
4. **API** - Dış sistemlerden güvenlik sorguları

---

**Hazır mısın?** Başla: `python ai_server.py` 🚀
