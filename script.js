const $ = (selector) => document.querySelector(selector);

const dbName = "SecureVaultDb";
const themeKey = "secureVaultTheme";
const oldPasswordDays = 90;
let db;
let session = null;
let pendingLogin = null;
let pendingVaultAction = null;

const els = {
  authView: $("#authView"),
  dashboardView: $("#dashboardView"),
  registerForm: $("#registerForm"),
  loginForm: $("#loginForm"),
  registerTab: $("#registerTab"),
  loginTab: $("#loginTab"),
  themeToggle: $("#themeToggle"),
  cryptoWarning: $("#cryptoWarning"),
  password: $("#password"),
  confirmPassword: $("#confirmPassword"),
  togglePassword: $("#togglePassword"),
  generatePassword: $("#generatePassword"),
  matchMessage: $("#matchMessage"),
  strengthLabel: $("#strengthLabel"),
  strengthBar: $("#strengthBar"),
  scoreText: $("#scoreText"),
  suggestionList: $("#suggestionList"),
  securityComments: $("#securityComments"),
  securityCommentsList: $("#securityCommentsList"),
  aiAnalysisButton: $("#aiAnalysisButton"),
  formMessage: $("#formMessage"),
  loginMessage: $("#loginMessage"),
  twoFactorBox: $("#twoFactorBox"),
  twoFactorCode: $("#twoFactorCode"),
  twoFactorEnabled: $("#twoFactorEnabled"),
  totpSetupBox: $("#totpSetupBox"),
  totpQrCode: $("#totpQrCode"),
  totpSecretPreview: $("#totpSecretPreview"),
  totpAccountPreview: $("#totpAccountPreview"),
  loginSubmit: $("#loginSubmit"),
  forgotPasswordButton: $("#forgotPasswordButton"),
  forgotPasswordModal: $("#forgotPasswordModal"),
  forgotPasswordForm: $("#forgotPasswordForm"),
  forgotShowQr: $("#forgotShowQr"),
  forgotQrBox: $("#forgotQrBox"),
  forgotQrCode: $("#forgotQrCode"),
  forgotQrStatus: $("#forgotQrStatus"),
  forgotQrSecretPreview: $("#forgotQrSecretPreview"),
  forgotQrAccountPreview: $("#forgotQrAccountPreview"),
  sidePanel: $("#qrSidePanel"),
  sidePanelClose: $("#sidePanelClose"),
  sideQrCode: $("#sideQrCode"),
  sideQrSecretPreview: $("#sideQrSecretPreview"),
  sideQrAccountPreview: $("#sideQrAccountPreview"),
  cancelForgotPassword: $("#cancelForgotPassword"),
  forgotPasswordMessage: $("#forgotPasswordMessage"),
  forgotEmail: $("#forgotEmail"),
  forgotNewPassword: $("#forgotNewPassword"),
  forgotConfirmPassword: $("#forgotConfirmPassword"),
  forgotTotpCode: $("#forgotTotpCode"),
  welcomeText: $("#welcomeText"),
  lockVault: $("#lockVault"),
  vaultForm: $("#vaultForm"),
  vaultMessage: $("#vaultMessage"),
  passwordList: $("#passwordList"),
  totalPasswords: $("#totalPasswords"),
  latestPassword: $("#latestPassword"),
  oldPasswordCount: $("#oldPasswordCount"),
  oldPasswordAlert: $("#oldPasswordAlert"),
  oldPasswordText: $("#oldPasswordText"),
  closeAlert: $("#closeAlert"),
  generateVaultPassword: $("#generateVaultPassword"),
  totalAnalyses: $("#totalAnalyses"),
  todayAnalyses: $("#todayAnalyses"),
  averageScore: $("#averageScore"),
  strongRatio: $("#strongRatio"),
  mediumRatio: $("#mediumRatio"),
  weakRatio: $("#weakRatio"),
  registeredUsers: $("#registeredUsers"),
  weaknessList: $("#weaknessList"),
  recentRiskList: $("#recentRiskList"),
  securityAverage: $("#securityAverage"),
  userList: $("#userList"),
  recentLoginList: $("#recentLoginList"),
  userAnalysisList: $("#userAnalysisList"),
  currentRole: $("#currentRole"),
  randomGenerator: $("#randomGenerator"),
  passphraseGenerator: $("#passphraseGenerator"),
  generatedPassword: $("#generatedPassword"),
  generatedScore: $("#generatedScore"),
  generatedBar: $("#generatedBar"),
  sidebarRole: $("#sidebarRole"),
  chartTooltip: $("#chartTooltip"),
  totpModal: $("#totpModal"),
  vaultTotpCode: $("#vaultTotpCode"),
  cancelTotp: $("#cancelTotp"),
  confirmTotp: $("#confirmTotp"),
  vaultTotpMessage: $("#vaultTotpMessage"),
  dailyChart: $("#dailyChart"),
  strengthChart: $("#strengthChart"),
  lengthChart: $("#lengthChart")
};

const checks = {
  length: $("#lengthCheck"),
  upper: $("#upperCheck"),
  lower: $("#lowerCheck"),
  number: $("#numberCheck"),
  symbol: $("#symbolCheck"),
  common: $("#commonCheck")
};

const commonPasswords = new Set([
  "123456", "12345678", "123456789", "password", "qwerty", "qwerty123",
  "admin", "admin123", "letmein", "welcome", "abc123", "111111",
  "sifre", "sifre123", "şifre", "şifre123"
]);

function bufferToBase64(buffer) {
  return btoa(String.fromCharCode(...new Uint8Array(buffer)));
}

function base64ToBuffer(value) {
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

function base32Encode(bytes) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  bytes.forEach((byte) => { bits += byte.toString(2).padStart(8, "0"); });
  return bits.match(/.{1,5}/g).map((chunk) => alphabet[parseInt(chunk.padEnd(5, "0"), 2)]).join("");
}

function base32Decode(secret) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = secret.replace(/=+$/g, "").replace(/\s/g, "").toUpperCase();
  let bits = "";
  for (const char of clean) bits += alphabet.indexOf(char).toString(2).padStart(5, "0");
  const bytes = bits.match(/.{1,8}/g)
    .filter((chunk) => chunk.length === 8)
    .map((chunk) => parseInt(chunk, 2));
  return new Uint8Array(bytes);
}

function createTotpSecret() {
  return base32Encode(randomBytes(20));
}

async function generateTotp(secret, timeStep = Math.floor(Date.now() / 30000)) {
  const key = await crypto.subtle.importKey("raw", base32Decode(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const counter = new ArrayBuffer(8);
  const view = new DataView(counter);
  view.setUint32(4, timeStep);
  const hmac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary = ((hmac[offset] & 0x7f) << 24)
    | ((hmac[offset + 1] & 0xff) << 16)
    | ((hmac[offset + 2] & 0xff) << 8)
    | (hmac[offset + 3] & 0xff);
  return String(binary % 1000000).padStart(6, "0");
}

async function verifyTotp(secret, code) {
  const clean = code.trim();
  if (!/^\d{6}$/.test(clean)) return false;
  const current = Math.floor(Date.now() / 30000);
  for (const drift of [-1, 0, 1]) {
    if (await generateTotp(secret, current + drift) === clean) return true;
  }
  return false;
}

async function digestBase64(text) {
  const bytes = new TextEncoder().encode(text);
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return bufferToBase64(hash);
}

async function deriveAuthHash(password, saltBase64) {
  const salt = base64ToBuffer(saltBase64);
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 160000, hash: "SHA-256" },
    key,
    256
  );
  return bufferToBase64(bits);
}

async function deriveVaultKey(password, saltBase64) {
  const salt = base64ToBuffer(saltBase64);
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 160000, hash: "SHA-256" },
    key,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptJson(data, key) {
  const iv = randomBytes(12);
  const encoded = new TextEncoder().encode(JSON.stringify(data));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoded);
  return { iv: bufferToBase64(iv), data: bufferToBase64(encrypted) };
}

async function decryptJson(payload, key) {
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBuffer(payload.iv) },
    key,
    base64ToBuffer(payload.data)
  );
  return JSON.parse(new TextDecoder().decode(decrypted));
}

function openDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(dbName, 2);
    request.onupgradeneeded = () => {
      const database = request.result;
      if (!database.objectStoreNames.contains("users")) {
        const users = database.createObjectStore("users", { keyPath: "emailHash" });
        users.createIndex("emailHash", "emailHash", { unique: true });
      }
      if (!database.objectStoreNames.contains("passwords")) {
        const passwords = database.createObjectStore("passwords", { keyPath: "id" });
        passwords.createIndex("userHash", "userHash", { unique: false });
      }
      if (!database.objectStoreNames.contains("analyses")) {
        const analyses = database.createObjectStore("analyses", { keyPath: "id" });
        analyses.createIndex("userHash", "userHash", { unique: false });
        analyses.createIndex("createdAt", "createdAt", { unique: false });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function storeGetAll(storeName) {
  return new Promise((resolve, reject) => {
    const request = db.transaction(storeName, "readonly").objectStore(storeName).getAll();
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function storeGet(storeName, key) {
  return new Promise((resolve, reject) => {
    const request = db.transaction(storeName, "readonly").objectStore(storeName).get(key);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function storePut(storeName, value) {
  return new Promise((resolve, reject) => {
    const request = db.transaction(storeName, "readwrite").objectStore(storeName).put(value);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function storeDelete(storeName, key) {
  return new Promise((resolve, reject) => {
    const request = db.transaction(storeName, "readwrite").objectStore(storeName).delete(key);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  });
}

function getPasswordsForUser(userHash) {
  return new Promise((resolve, reject) => {
    const results = [];
    const tx = db.transaction("passwords", "readonly");
    const index = tx.objectStore("passwords").index("userHash");
    const request = index.openCursor(IDBKeyRange.only(userHash));
    request.onsuccess = () => {
      const cursor = request.result;
      if (!cursor) {
        resolve(results);
        return;
      }
      results.push(cursor.value);
      cursor.continue();
    };
    request.onerror = () => reject(request.error);
  });
}

function analyzePassword(password) {
  const normalized = password.toLowerCase().trim();
  const results = {
    length: password.length >= 8,
    upper: /[A-ZÇĞİÖŞÜ]/.test(password),
    lower: /[a-zçğıöşü]/.test(password),
    number: /\d/.test(password),
    symbol: /[^A-Za-z0-9ÇĞİÖŞÜçğıöşü]/.test(password),
    common: password.length > 0 && !commonPasswords.has(normalized)
  };
  const baseScore = Object.values(results).filter(Boolean).length;
  const lengthBonus = password.length >= 12 ? 10 : 0;
  const score = password.length ? Math.min(100, Math.round((baseScore / 6) * 90) + lengthBonus) : 0;
  
  // Calculate entropy: log2(charset_size) * password_length
  let charsetSize = 0;
  if (/[a-zçğıöşü]/.test(password)) charsetSize += 26;
  if (/[A-ZÇĞİÖŞÜ]/.test(password)) charsetSize += 26;
  if (/\d/.test(password)) charsetSize += 10;
  if (/[^A-Za-z0-9ÇĞİÖŞÜçğıöşü]/.test(password)) charsetSize += 32;
  const entropy = charsetSize > 0 ? Math.log2(charsetSize) * password.length : 0;
  
  return { results, score, entropy: entropy.toFixed(1) };
}

function getStrength(score) {
  if (score === 0) return { label: "Bekleniyor", color: "#dc2626" };
  if (score < 40) return { label: "Zayıf", color: "#dc2626" };
  if (score < 65) return { label: "Orta", color: "#d97706" };
  if (score < 85) return { label: "İyi", color: "#16a34a" };
  return { label: "Çok güçlü", color: "#0f766e" };
}

function estimateCrackTime(entropyBits) {
  // Assumptions: 1 billion guesses/second (GPU brute force), 50% average success (2^(bits-1) attempts)
  const bits = parseFloat(entropyBits) || 0;
  if (bits === 0) return "Hesaplanamadı";
  
  const attempts = Math.pow(2, Math.max(0, bits - 1));
  const guessesPerSecond = 1e9; // 1 billion per second
  const secondsToBreak = attempts / guessesPerSecond;
  
  if (secondsToBreak < 1) return "< 1 saniye";
  if (secondsToBreak < 60) return Math.round(secondsToBreak) + " saniye";
  
  const minutes = secondsToBreak / 60;
  if (minutes < 60) return Math.round(minutes) + " dakika";
  
  const hours = minutes / 60;
  if (hours < 24) return Math.round(hours) + " saat";
  
  const days = hours / 24;
  if (days < 365) return Math.round(days) + " gün";
  
  const years = days / 365;
  if (years < 1e6) return Math.round(years).toLocaleString("tr-TR") + " yıl";
  
  const millions = years / 1e6;
  if (millions < 1e9) return Math.round(millions * 10) / 10 + " milyon yıl";
  
  const billions = millions / 1e3;
  return Math.round(billions * 10) / 10 + " milyar yıl";
}

function generateSecurityComments(password, { results, score, entropy }) {
  const comments = [];
  
  // Entropy-based comments
  if (entropy < 30) {
    comments.push({ text: "⚠️ Entropi çok düşük - şifre hızla kırılabilir.", type: "warning" });
  } else if (entropy < 50) {
    comments.push({ text: "⚠️ Orta düzey entropi - daha karmaşık karakterler ekleyin.", type: "warning" });
  } else if (entropy >= 70) {
    comments.push({ text: "✓ Çok yüksek entropi - mükemmel güvenlik seviyesi.", type: "ok" });
  } else if (entropy >= 50) {
    comments.push({ text: "✓ İyi entropi seviyesi - çoğu saldırıya karşı güvenli.", type: "ok" });
  }
  
  // Length-based comments
  if (password.length < 8) {
    comments.push({ text: "📏 Şifre çok kısa - en az 12 karakter önerilir.", type: "warning" });
  } else if (password.length < 12) {
    comments.push({ text: "📏 Şifrenizi 12+ karakter yapabilirseniz daha güvenli olur.", type: "info" });
  } else if (password.length >= 16) {
    comments.push({ text: "📏 Uzun şifre - harika seçim!", type: "ok" });
  }
  
  // Character diversity comments
  const charTypes = [results.upper, results.lower, results.number, results.symbol].filter(Boolean).length;
  if (charTypes === 4) {
    comments.push({ text: "🎯 4 karakter türü kullandınız - maksimum çeşitlilik!", type: "ok" });
  } else if (charTypes === 3) {
    comments.push({ text: "🎯 3 karakter türü var - bir tür daha ekleyebilirsiniz.", type: "info" });
  } else if (charTypes < 3) {
    comments.push({ text: "⚠️ Daha fazla karakter türü kullanın (büyük, küçük, rakam, sembol).", type: "warning" });
  }
  
  // Common password check
  if (!results.common) {
    comments.push({ text: "🚩 Bu yaygın bir şifredir - daha orijinal bir tane seçin.", type: "warning" });
  } else {
    comments.push({ text: "✓ Yaygın şifre değildir - iyi seçim.", type: "ok" });
  }
  
  // Score-based recommendations
  if (score < 40) {
    comments.push({ text: "⚡ Şifrenizi güçlendirmek için öneriler bölümüne bakın.", type: "warning" });
  } else if (score >= 85) {
    comments.push({ text: "🛡️ Mükemmel güvenlik puanı - bu şifre ile güvendesiniz.", type: "ok" });
  }
  
  // Pattern-based comments
  if (/(.)\1{2,}/.test(password)) {
    comments.push({ text: "🔄 Ardışık tekrarlayan karakterler var - bunlardan kaçının.", type: "warning" });
  }
  
  if (/123|234|345|456|567|678|789|890|abc|bcd|cde|def/.test(password.toLowerCase())) {
    comments.push({ text: "🔤 Sıralı karakterler tespit edildi - bu zafiyeti kaldırın.", type: "warning" });
  }
  
  // 2FA recommendation
  if (score < 75) {
    comments.push({ text: "🔐 Bu şifre ile 2 faktörlü doğrulama kesinlikle etkinleştirin.", type: "info" });
  }
  
  return comments.length > 0 ? comments : [{ text: "ℹ️ Analiz bekleniyor - şifre yazın.", type: "info" }];
}

async function getAIComment(password, analysis) {
  try {
    const response = await fetch("http://localhost:8001", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password, analysis })
    });
    
    if (!response.ok) throw new Error(`Server error: ${response.status}`);
    
    const result = await response.json();
    return result.comment || "AI analiz yapılamadı.";
  } catch (error) {
    console.warn("AI Server unavailable:", error.message);
    return null; // Return null if AI unavailable - will use rule-based comments only
  }
}

async function addAICommentToAnalysis() {
  const password = els.password.value;
  if (password.length < 3) return; // Don't bother with very short passwords
  
  const analysisResult = analyzePassword(password);
  
  // Show loading state
  const loader = document.createElement("p");
  loader.className = "comment-item info";
  loader.textContent = "🤖 AI analiz yapılıyor...";
  els.securityCommentsList.appendChild(loader);
  
  try {
    const aiComment = await getAIComment(password, analysisResult);
    
    // Remove loader
    loader.remove();
    
    if (aiComment) {
      // Add AI comment with special styling
      const aiItem = document.createElement("p");
      aiItem.className = "comment-item ai-generated";
      aiItem.innerHTML = `<strong>🤖 AI Yorum:</strong> ${aiComment}`;
      els.securityCommentsList.insertBefore(aiItem, els.securityCommentsList.firstChild);
    }
  } catch (error) {
    loader.textContent = "⚠️ AI sunucusu kullanılamadı (Ollama kurulu mu?)";
  }
}

function getRisk(score) {
  if (score < 40) return "Zayıf";
  if (score < 65) return "Orta";
  return "Güçlü";
}

function getWeaknesses(results, password) {
  const weaknesses = [];
  if (!results.length) weaknesses.push("Kısa şifre");
  if (!results.symbol) weaknesses.push("Özel karakter eksikliği");
  if (!results.common) weaknesses.push("Yaygın şifre kullanımı");
  if (!results.upper) weaknesses.push("Büyük harf eksikliği");
  if (!results.number) weaknesses.push("Rakam eksikliği");
  if (password.length && password.length < 12) weaknesses.push("12 karakterden kısa");
  return weaknesses;
}

async function recordAnalysis(password, source = "manual") {
  if (!db || !password) return;
  const { results, score } = analyzePassword(password);
  await storePut("analyses", {
    id: crypto.randomUUID(),
    userHash: session?.user?.emailHash || "anonymous",
    source,
    score,
    risk: getRisk(score),
    length: password.length,
    weaknesses: getWeaknesses(results, password),
    createdAt: new Date().toISOString()
  });
}

function getSuggestions(results, password) {
  const suggestions = [];
  if (!password) return ["Şifre yazmaya başlayın."];
  if (!results.length) suggestions.push("Şifreyi en az 8 karakter yapın.");
  if (password.length < 12) suggestions.push("12 karakter veya üzeri daha güçlü olur.");
  if (!results.upper) suggestions.push("En az bir büyük harf ekleyin.");
  if (!results.lower) suggestions.push("En az bir küçük harf ekleyin.");
  if (!results.number) suggestions.push("En az bir rakam ekleyin.");
  if (!results.symbol) suggestions.push("Özel karakter ekleyin: ! @ # $ gibi.");
  if (!results.common) suggestions.push("Çok yaygın bir şifre kullanmayın.");
  return suggestions.length ? suggestions : ["Şifre güvenlik kriterlerini karşılıyor."];
}

function updatePasswordMatch() {
  if (!els.confirmPassword.value) {
    els.matchMessage.textContent = "Şifre eşleşmesi bekleniyor.";
    els.matchMessage.className = "hint";
    return false;
  }
  const isMatch = els.password.value === els.confirmPassword.value;
  els.matchMessage.textContent = isMatch ? "Şifreler eşleşiyor." : "Şifreler eşleşmiyor.";
  els.matchMessage.className = isMatch ? "hint valid" : "hint error";
  return isMatch;
}

function validateForgotPasswordForm() {
  if (!els.forgotPasswordForm.checkValidity()) {
    els.forgotPasswordMessage.textContent = "Lütfen tüm alanları eksiksiz doldurun.";
    els.forgotPasswordMessage.className = "message error";
    return false;
  }

  if (els.forgotNewPassword.value !== els.forgotConfirmPassword.value) {
    els.forgotPasswordMessage.textContent = "Yeni şifre ve tekrar aynı olmalı.";
    els.forgotPasswordMessage.className = "message error";
    return false;
  }

  const { results, score } = analyzePassword(els.forgotNewPassword.value);
  if (!results.common || score < 65) {
    els.forgotPasswordMessage.textContent = "Yeni ana şifre daha güçlü ve yaygın olmayan olmalı.";
    els.forgotPasswordMessage.className = "message error";
    return false;
  }

  return true;
}

function resetForgotPasswordForm() {
  els.forgotPasswordForm.reset();
  els.forgotPasswordMessage.textContent = "";
  els.forgotQrStatus.textContent = "";
  els.forgotTotpCode.value = "";
}

function openForgotPasswordModal() {
  resetForgotPasswordForm();
  els.forgotQrBox.classList.add("hidden");
  els.forgotPasswordModal.classList.remove("hidden");
  els.forgotEmail.focus();
}

async function updateForgotPasswordQrPreview() {
  const email = els.forgotEmail.value.trim().toLowerCase();
  if (!email) {
    els.forgotQrStatus.textContent = "Lütfen e-posta girin.";
    els.forgotQrBox.classList.add("hidden");
    return;
  }

  const user = await storeGet("users", await digestBase64(email));
  if (!user) {
    els.forgotQrStatus.textContent = "Bu e-posta ile kayıt bulunamadı.";
    els.forgotQrBox.classList.add("hidden");
    return;
  }

  if (!user.twoFactor || !user.totpSecret) {
    els.forgotQrStatus.textContent = "Bu hesapta Google Authenticator kurulmamış.";
    els.forgotQrBox.classList.add("hidden");
    return;
  }

  const issuer = "Sifre Kasasi";
  const label = `${issuer}:${email}`;
  const otpUri = `otpauth://totp/${encodeURIComponent(label)}?secret=${encodeURIComponent(user.totpSecret)}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
  els.forgotQrCode.src = `https://api.qrserver.com/v1/create-qr-code/?size=190x190&data=${encodeURIComponent(otpUri)}`;
  els.forgotQrSecretPreview.textContent = user.totpSecret;
  els.forgotQrAccountPreview.textContent = `Hesap: Sifre Kasasi (${email})`;
  els.forgotQrStatus.textContent = "";
  els.forgotQrBox.classList.remove("hidden");
  // After QR is visible, ensure the TOTP input is scrolled into view.
  const scrollToTotp = () => {
    if (!els.forgotTotpCode) return;
    try { scrollIntoModalView(els.forgotTotpCode); } catch (e) { try { els.forgotTotpCode.focus(); } catch (_) {} }
    // fallback attempts in case layout is still stabilizing
    setTimeout(() => { try { scrollIntoModalView(els.forgotTotpCode); } catch (_) {} }, 120);
    setTimeout(() => { try { scrollIntoModalView(els.forgotTotpCode); } catch (_) {} }, 400);
  };
  els.forgotQrCode.onload = scrollToTotp;
  if (els.forgotQrCode.complete) setTimeout(scrollToTotp, 50);
}

function openQrSidePanel(user) {
  if (!user || !user.totpSecret) return;
  const email = user.email || "kullanici@example.com";
  const issuer = "Sifre Kasasi";
  const label = `${issuer}:${email}`;
  const otpUri = `otpauth://totp/${encodeURIComponent(label)}?secret=${encodeURIComponent(user.totpSecret)}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
  els.sideQrCode.src = `https://api.qrserver.com/v1/create-qr-code/?size=260x260&data=${encodeURIComponent(otpUri)}`;
  els.sideQrSecretPreview.textContent = user.totpSecret;
  els.sideQrAccountPreview.textContent = `Hesap: Sifre Kasasi (${email})`;
  els.sidePanel.classList.add("open");
  els.sidePanel.classList.remove("hidden");
}

function closeQrSidePanel() {
  els.sidePanel.classList.remove("open");
  setTimeout(() => { els.sidePanel.classList.add("hidden"); }, 260);
}

async function showQrSidePanel() {
  const email = els.forgotEmail.value.trim().toLowerCase();
  if (!email) { els.forgotQrStatus.textContent = "Lütfen e-posta girin."; return; }
  const user = await storeGet("users", await digestBase64(email));
  if (!user) { els.forgotQrStatus.textContent = "Bu e-posta ile kayıt bulunamadı."; return; }
  if (!user.twoFactor || !user.totpSecret) { els.forgotQrStatus.textContent = "Bu hesapta Google Authenticator kurulmamış."; return; }
  els.forgotQrStatus.textContent = "";
  openQrSidePanel(user);
}

function scrollIntoModalView(target) {
  if (!target) return;
  // find the nearest scrollable ancestor (the modal-box)
  let ancestor = target.parentElement;
  while (ancestor && ancestor !== document.body) {
    const style = window.getComputedStyle(ancestor);
    const overflowY = style.overflowY;
    if (overflowY === 'auto' || overflowY === 'scroll') break;
    ancestor = ancestor.parentElement;
  }
  const container = ancestor || document.scrollingElement || document.documentElement;
  try {
    const targetRect = target.getBoundingClientRect();
    const containerRect = container.getBoundingClientRect ? container.getBoundingClientRect() : { top: 0, height: window.innerHeight };
    const offset = targetRect.top - (containerRect.top + containerRect.height / 2) + (targetRect.height / 2);
    if ('scrollTo' in container) {
      container.scrollTo({ top: container.scrollTop + offset, behavior: 'smooth' });
    } else {
      container.scrollTop = container.scrollTop + offset;
    }
    // focus the input so keyboard appears on mobile
    try { target.focus({ preventScroll: true }); } catch (e) { target.focus(); }
  } catch (e) {
    try { target.focus(); } catch (er) { /* ignore */ }
  }
}

function closeForgotPasswordModal() {
  els.forgotPasswordModal.classList.add("hidden");
  resetForgotPasswordForm();
}

async function handleForgotPasswordReset(event) {
  event.preventDefault();
  if (!validateForgotPasswordForm()) return;

  const email = els.forgotEmail.value.trim().toLowerCase();
  const user = await storeGet("users", await digestBase64(email));
  if (!user) {
    els.forgotPasswordMessage.textContent = "Bu e-posta ile kayıt bulunamadı.";
    els.forgotPasswordMessage.className = "message error";
    return;
  }

  if (user.twoFactor) {
    if (!els.forgotTotpCode.value.trim()) {
      els.forgotPasswordMessage.textContent = "Google Authenticator kodunu girin.";
      els.forgotPasswordMessage.className = "message error";
      return;
    }
    if (!await verifyTotp(user.totpSecret, els.forgotTotpCode.value.trim())) {
      els.forgotPasswordMessage.textContent = "Google Authenticator kodu hatalı.";
      els.forgotPasswordMessage.className = "message error";
      return;
    }
  }

  const salt = bufferToBase64(randomBytes(16));
  const authHash = await deriveAuthHash(els.forgotNewPassword.value, salt);
  user.salt = salt;
  user.authHash = authHash;
  user.twoFactor = false;
  user.totpSecret = "";
  user.updatedAt = new Date().toISOString();
  await storePut("users", user);

  const passwordRecords = await getPasswordsForUser(user.emailHash);
  for (const record of passwordRecords) {
    await storeDelete("passwords", record.id);
  }

  els.forgotPasswordMessage.textContent = "Ana şifreniz sıfırlandı. Tüm kayıtlı kasanız silindi.";
  els.forgotPasswordMessage.className = "message success";
  setTimeout(() => closeForgotPasswordModal(), 1600);
}

function updateAnalysis() {
  const password = els.password.value;
  const analysisResult = analyzePassword(password);
  const { results, score, entropy } = analysisResult;
  const strength = getStrength(score);
  Object.entries(results).forEach(([key, isValid]) => checks[key].classList.toggle("valid", isValid));
  els.strengthLabel.textContent = strength.label;
  els.strengthLabel.style.color = strength.color;
  const crackTime = estimateCrackTime(entropy);
  els.scoreText.textContent = `Şifre puanı: ${score}/100 • Entropi: ${entropy} bit • Kırılma: ${crackTime}`;
  els.strengthBar.style.width = `${score}%`;
  els.strengthBar.style.backgroundColor = strength.color;
  els.suggestionList.innerHTML = getSuggestions(results, password).map((item) => `<li>${item}</li>`).join("");
  
  // Display security comments
  if (password.length > 0) {
    const comments = generateSecurityComments(password, analysisResult);
    els.securityCommentsList.innerHTML = comments
      .map((comment) => `<p class="comment-item ${comment.type}">${comment.text}</p>`)
      .join("");
    els.securityComments.classList.remove("hidden");
  } else {
    els.securityComments.classList.add("hidden");
  }
  
  updatePasswordMatch();
}

function generateStrongPassword() {
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const number = "23456789";
  const symbol = "!@#$%&*?";
  const all = upper + lower + number + symbol;
  const chars = [
    upper[Math.floor(Math.random() * upper.length)],
    lower[Math.floor(Math.random() * lower.length)],
    number[Math.floor(Math.random() * number.length)],
    symbol[Math.floor(Math.random() * symbol.length)]
  ];
  while (chars.length < 16) chars.push(all[Math.floor(Math.random() * all.length)]);
  return chars.sort(() => Math.random() - 0.5).join("");
}

function generatePassphrase() {
  const words = ["mavi", "nehir", "kilit", "bulut", "radar", "limon", "atlas", "kuzey", "orman", "deniz", "gunes", "kalem"];
  const picked = [];
  while (picked.length < 4) picked.push(words[Math.floor(Math.random() * words.length)]);
  return `${picked.join("-")}-${Math.floor(10 + Math.random() * 90)}!`;
}

function setMode(mode) {
  const register = mode === "register";
  els.registerForm.classList.toggle("hidden", !register);
  els.loginForm.classList.toggle("hidden", register);
  els.registerTab.classList.toggle("active", register);
  els.loginTab.classList.toggle("active", !register);
  els.formMessage.textContent = "";
  els.loginMessage.textContent = "";
  pendingLogin = null;
  pendingVaultAction = null;
  els.twoFactorBox.classList.add("hidden");
  els.loginSubmit.textContent = "Giriş yap";
}

function updateTotpSetupPreview() {
  if (!els.twoFactorEnabled.checked) {
    els.totpSetupBox.classList.add("hidden");
    return;
  }
  if (!els.totpSecretPreview.dataset.secret) {
    els.totpSecretPreview.dataset.secret = createTotpSecret();
  }
  const email = $("#email").value.trim().toLowerCase() || "kullanici@example.com";
  const secret = els.totpSecretPreview.dataset.secret;
  const issuer = "Sifre Kasasi";
  const label = `${issuer}:${email}`;
  const otpUri = `otpauth://totp/${encodeURIComponent(label)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
  els.totpQrCode.src = `https://api.qrserver.com/v1/create-qr-code/?size=190x190&data=${encodeURIComponent(otpUri)}`;
  els.totpSecretPreview.textContent = els.totpSecretPreview.dataset.secret;
  els.totpAccountPreview.textContent = `Hesap: Şifre Kasası (${email})`;
  els.totpSetupBox.classList.remove("hidden");
}

function applyTheme(theme) {
  document.body.classList.toggle("dark", theme === "dark");
  els.themeToggle.textContent = theme === "dark" ? "Açık tema" : "Koyu tema";
  localStorage.setItem(themeKey, theme);
}

function formatDate(value) {
  return new Date(value).toLocaleDateString("tr-TR");
}

function ageInDays(value) {
  return Math.floor((Date.now() - new Date(value).getTime()) / 86400000);
}

async function registerUser(event) {
  event.preventDefault();
  if (!els.registerForm.checkValidity()) {
    els.formMessage.textContent = "Lütfen tüm kayıt alanlarını doldurun.";
    els.formMessage.className = "message error";
    return;
  }

  const email = $("#email").value.trim().toLowerCase();
  const existing = await storeGet("users", await digestBase64(email));
  const userCount = (await storeGetAll("users")).length;
  const { results, score } = analyzePassword(els.password.value);

  if (existing) {
    els.formMessage.textContent = "Bu e-posta ile kayıt var.";
    els.formMessage.className = "message error";
    return;
  }
  if (!updatePasswordMatch()) {
    els.formMessage.textContent = "Şifre tekrarı aynı olmalı.";
    els.formMessage.className = "message error";
    return;
  }
  if (!results.common || score < 65) {
    els.formMessage.textContent = "Kayıt için daha güçlü ve yaygın olmayan bir ana şifre seçin.";
    els.formMessage.className = "message error";
    return;
  }

  const emailHash = await digestBase64(email);
  const salt = bufferToBase64(randomBytes(16));
  const authHash = await deriveAuthHash(els.password.value, salt);
  const user = {
    emailHash,
    fullName: $("#fullName").value.trim(),
    email,
    salt,
    authHash,
    twoFactor: els.twoFactorEnabled.checked,
    totpSecret: els.twoFactorEnabled.checked ? els.totpSecretPreview.dataset.secret : "",
    role: userCount === 0 ? "Admin" : "Kullanıcı",
    loginHistory: [],
    createdAt: new Date().toISOString()
  };
  await storePut("users", user);
  await recordAnalysis(els.password.value, "register");
  els.formMessage.textContent = "Kayıt başarılı. Artık giriş yapabilirsiniz.";
  els.formMessage.className = "message success";
  els.registerForm.reset();
  els.totpSecretPreview.dataset.secret = "";
  updateTotpSetupPreview();
  updateAnalysis();
  setMode("login");
}

async function loginUser(event) {
  event.preventDefault();
  if (!els.loginForm.checkValidity()) {
    els.loginMessage.textContent = "Lütfen e-posta ve ana şifre girin.";
    els.loginMessage.className = "message error";
    return;
  }

  if (pendingLogin) {
    if (!await verifyTotp(pendingLogin.user.totpSecret, els.twoFactorCode.value)) {
      els.loginMessage.textContent = "Google Authenticator kodu hatalı.";
      els.loginMessage.className = "message error";
      return;
    }
    await startSession(pendingLogin.user, pendingLogin.key);
    return;
  }

  const email = $("#loginEmail").value.trim().toLowerCase();
  const password = $("#loginPassword").value;
  const user = await storeGet("users", await digestBase64(email));
  if (!user || await deriveAuthHash(password, user.salt) !== user.authHash) {
    els.loginMessage.textContent = "E-posta veya ana şifre hatalı.";
    els.loginMessage.className = "message error";
    return;
  }

  const key = await deriveVaultKey(password, user.salt);
  if (user.twoFactor) {
    if (!user.totpSecret) {
      els.loginMessage.textContent = "Bu hesapta Google Authenticator kurulumu eksik. Yeni hesapla 2FA kurulumu yapın.";
      els.loginMessage.className = "message error";
      return;
    }
    pendingLogin = { user, key };
    els.twoFactorBox.classList.remove("hidden");
    els.loginSubmit.textContent = "Kodu doğrula";
    els.loginMessage.textContent = "Google Authenticator kodunu girin.";
    els.loginMessage.className = "message";
    return;
  }

  await startSession(user, key);
}

async function startSession(user, key) {
  user.loginHistory = [...(user.loginHistory || []), new Date().toISOString()].slice(-10);
  await storePut("users", user);
  session = { user, key };
  pendingLogin = null;
  els.authView.classList.add("hidden");
  els.dashboardView.classList.remove("hidden");
  els.welcomeText.textContent = `${user.fullName} hesabına giriş yapıldı.`;
  els.loginForm.reset();
  els.twoFactorBox.classList.add("hidden");
  els.loginSubmit.textContent = "Giriş yap";
  await renderDashboard();
}

async function saveVaultPassword(event) {
  event.preventDefault();
  if (!session || !els.vaultForm.checkValidity()) {
    els.vaultMessage.textContent = "Lütfen zorunlu alanları doldurun.";
    els.vaultMessage.className = "message error";
    return;
  }

  const now = new Date().toISOString();
  const plain = {
    title: $("#siteName").value.trim(),
    username: $("#siteUsername").value.trim(),
    password: $("#sitePassword").value,
    url: $("#siteUrl").value.trim(),
    note: $("#siteNote").value.trim()
  };
  await recordAnalysis(plain.password, "vault");
  const encrypted = await encryptJson(plain, session.key);
  await storePut("passwords", {
    id: crypto.randomUUID(),
    userHash: session.user.emailHash,
    encrypted,
    titleHint: plain.title,
    createdAt: now,
    updatedAt: now
  });

  els.vaultForm.reset();
  els.vaultMessage.textContent = "Şifre şifrelenmiş şekilde kaydedildi.";
  els.vaultMessage.className = "message success";
  await renderDashboard();
}

async function renderDashboard() {
  const records = await getPasswordsForUser(session.user.emailHash);
  const decrypted = [];
  for (const record of records) {
    decrypted.push({ ...record, plain: await decryptJson(record.encrypted, session.key) });
  }
  decrypted.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));

  const oldRecords = decrypted.filter((item) => ageInDays(item.updatedAt) >= oldPasswordDays);
  els.totalPasswords.textContent = decrypted.length;
  els.latestPassword.textContent = decrypted[0]?.plain.title || "Yok";
  els.oldPasswordCount.textContent = oldRecords.length;

  if (!decrypted.length) {
    els.passwordList.innerHTML = '<p class="empty">Henüz kayıtlı şifre yok.</p>';
  } else {
    els.passwordList.innerHTML = decrypted.map((item) => `
      <article class="password-item">
        <div class="password-main">
          <div>
            <strong>${escapeHtml(item.plain.title)}</strong>
            <div class="password-meta">${escapeHtml(item.plain.username)} • Eklenme: ${formatDate(item.createdAt)}</div>
          </div>
          <span class="password-meta">${ageInDays(item.updatedAt)} gün önce</span>
        </div>
        <div class="password-value" id="value-${item.id}">••••••••••••</div>
        ${item.plain.url ? `<a href="${escapeAttr(item.plain.url)}" target="_blank" rel="noreferrer">${escapeHtml(item.plain.url)}</a>` : ""}
        ${item.plain.note ? `<p class="password-meta">${escapeHtml(item.plain.note)}</p>` : ""}
        <div class="item-actions">
          <button type="button" class="secondary compact" data-action="show" data-id="${item.id}">Göster</button>
          <button type="button" class="secondary compact" data-action="copy" data-id="${item.id}">Kopyala</button>
          <button type="button" class="danger compact" data-action="delete" data-id="${item.id}">Sil</button>
        </div>
      </article>
    `).join("");
  }

  window.decryptedVaultItems = decrypted;
  if (oldRecords.length) {
    els.oldPasswordText.textContent = `${oldRecords.length} şifre ${oldPasswordDays} günden uzun süredir güncellenmemiş. Değiştirmeniz önerilir.`;
    els.oldPasswordAlert.classList.remove("hidden");
  }
  await renderAnalytics();
}

function getLast30Days() {
  const days = [];
  for (let index = 29; index >= 0; index--) {
    const date = new Date();
    date.setDate(date.getDate() - index);
    days.push(date.toISOString().slice(0, 10));
  }
  return days;
}

function countBy(items, getter) {
  return items.reduce((acc, item) => {
    const key = getter(item);
    acc[key] = (acc[key] || 0) + 1;
    return acc;
  }, {});
}

function percent(count, total) {
  return total ? `${Math.round((count / total) * 100)}%` : "0%";
}

async function renderAnalytics() {
  const users = await storeGetAll("users");
  const analyses = await storeGetAll("analyses");
  const last30 = getLast30Days();
  const last30Analyses = analyses.filter((item) => last30.includes(item.createdAt.slice(0, 10)));
  const today = new Date().toISOString().slice(0, 10);
  const total = analyses.length;
  const average = total ? Math.round(analyses.reduce((sum, item) => sum + item.score, 0) / total) : 0;
  const riskCounts = countBy(analyses, (item) => item.risk);

  els.totalAnalyses.textContent = total;
  els.todayAnalyses.textContent = analyses.filter((item) => item.createdAt.slice(0, 10) === today).length;
  els.averageScore.textContent = average;
  els.securityAverage.textContent = `${average}/100`;
  els.strongRatio.textContent = percent(riskCounts["Güçlü"] || 0, total);
  els.mediumRatio.textContent = percent(riskCounts["Orta"] || 0, total);
  els.weakRatio.textContent = percent(riskCounts["Zayıf"] || 0, total);
  els.registeredUsers.textContent = users.length;
  els.currentRole.textContent = `Rol: ${session.user.role || "Kullanıcı"}`;
  els.sidebarRole.textContent = session.user.role || "Kullanıcı";

  renderWeaknesses(analyses);
  renderRiskList(analyses);
  renderUserManagement(users, analyses);
  drawLineChart(els.dailyChart, last30.map((day) => analyses.filter((item) => item.createdAt.slice(0, 10) === day).length), last30.map((day) => day.slice(5)));
  drawPieChart(els.strengthChart, [
    { label: "Güçlü", value: riskCounts["Güçlü"] || 0, color: "#16a34a" },
    { label: "Orta", value: riskCounts["Orta"] || 0, color: "#d97706" },
    { label: "Zayıf", value: riskCounts["Zayıf"] || 0, color: "#dc2626" }
  ]);
  const lengthCounts = countBy(last30Analyses, (item) => item.length);
  const topLengths = Object.entries(lengthCounts).sort((a, b) => b[1] - a[1]).slice(0, 8);
  drawBarChart(els.lengthChart, topLengths.map(([length]) => `${length} kr.`), topLengths.map(([, value]) => value));
}

function renderWeaknesses(analyses) {
  const weaknessCounts = {};
  analyses.forEach((item) => item.weaknesses.forEach((weakness) => {
    weaknessCounts[weakness] = (weaknessCounts[weakness] || 0) + 1;
  }));
  const rows = Object.entries(weaknessCounts).sort((a, b) => b[1] - a[1]).slice(0, 6);
  els.weaknessList.innerHTML = rows.length
    ? rows.map(([name, count]) => `<li>${escapeHtml(name)} <strong>${count}</strong></li>`).join("")
    : "<li>Henüz analiz yok.</li>";
}

function renderRiskList(analyses) {
  const recent = [...analyses].sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt)).slice(0, 8);
  els.recentRiskList.innerHTML = recent.length
    ? recent.map((item) => `<div class="risk-chip ${riskClass(item.risk)}"><span>${item.risk}</span><strong>${item.score}/100</strong></div>`).join("")
    : '<div class="risk-chip">Henüz analiz yok.</div>';
}

function riskClass(risk) {
  if (risk === "Güçlü") return "strong";
  if (risk === "Orta") return "medium";
  return "weak";
}

function renderUserManagement(users, analyses) {
  els.userList.innerHTML = users.length
    ? users.map((user) => `<div class="mini-row"><strong>${escapeHtml(user.fullName)}</strong><span>${escapeHtml(user.email)} • ${user.role || "Kullanıcı"}</span></div>`).join("")
    : '<div class="mini-row">Kullanıcı yok.</div>';

  const recentLogins = users
    .map((user) => ({ ...user, lastLogin: (user.loginHistory || []).at(-1) }))
    .filter((user) => user.lastLogin)
    .sort((a, b) => new Date(b.lastLogin) - new Date(a.lastLogin))
    .slice(0, 6);
  els.recentLoginList.innerHTML = recentLogins.length
    ? recentLogins.map((user) => `<div class="mini-row"><strong>${escapeHtml(user.fullName)}</strong><span>${formatDate(user.lastLogin)}</span></div>`).join("")
    : '<div class="mini-row">Henüz giriş kaydı yok.</div>';

  els.userAnalysisList.innerHTML = users.length
    ? users.map((user) => {
      const own = analyses.filter((item) => item.userHash === user.emailHash);
      const avg = own.length ? Math.round(own.reduce((sum, item) => sum + item.score, 0) / own.length) : 0;
      return `<div class="mini-row"><strong>${escapeHtml(user.fullName)}</strong><span>${own.length} analiz • Ortalama ${avg}/100</span></div>`;
    }).join("")
    : '<div class="mini-row">Analiz geçmişi yok.</div>';
}

function drawLineChart(canvas, values, labels) {
  const ctx = prepareCanvas(canvas);
  const { width, height } = canvas;
  drawChartFrame(ctx, width, height);
  const hasData = values.some((value) => value > 0);
  const series = hasData ? values : [1, 2, 1, 3, 2, 4, 3, 5, 4, 6, 5, 7, 6, 8, 6, 7, 5, 6, 4, 5, 3, 4, 3, 5, 4, 6, 5, 7, 6, 8];
  const max = Math.max(1, ...values);
  const plot = getPlotArea(width, height);
  const effectiveMax = hasData ? max : 8;
  const points = [];
  ctx.strokeStyle = hasData ? "#38bdf8" : "rgba(56, 189, 248, 0.38)";
  ctx.lineWidth = 3;
  ctx.beginPath();
  series.forEach((value, index) => {
    const x = plot.left + (index / Math.max(1, series.length - 1)) * plot.width;
    const y = plot.bottom - (value / effectiveMax) * plot.height;
    index ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
  });
  ctx.stroke();
  series.forEach((value, index) => {
    if (hasData && value === 0) return;
    if (!hasData && index % 5 !== 0 && index !== series.length - 1) return;
    const x = plot.left + (index / Math.max(1, series.length - 1)) * plot.width;
    const y = plot.bottom - (value / effectiveMax) * plot.height;
    ctx.fillStyle = hasData ? "#38bdf8" : "rgba(56, 189, 248, 0.75)";
    ctx.beginPath();
    ctx.arc(x, y, 4, 0, Math.PI * 2);
    ctx.fill();
    points.push({ x, y, radius: 12, text: `${labels[index] || "Gün"}: ${value} analiz` });
  });
  canvas.chartPoints = points;
  drawBottomLabels(ctx, labels, plot);
  if (!hasData) drawEmptyHint(ctx, width, height, "Örnek görünüm - analiz geldikçe güncellenir");
}

function drawPieChart(canvas, slices) {
  const ctx = prepareCanvas(canvas);
  const { width, height } = canvas;
  drawChartFrame(ctx, width, height, false);
  const hasData = slices.some((slice) => slice.value > 0);
  const drawSlices = hasData ? slices : [
    { label: "Güçlü", value: 45, color: "#16a34a" },
    { label: "Orta", value: 35, color: "#d97706" },
    { label: "Zayıf", value: 20, color: "#dc2626" }
  ];
  const total = drawSlices.reduce((sum, item) => sum + item.value, 0) || 1;
  let start = -Math.PI / 2;
  const cx = Math.round(width * 0.45);
  const cy = Math.round(height * 0.52);
  const radius = Math.min(width, height) * 0.28;
  const segments = [];
  drawSlices.forEach((slice) => {
    const angle = (slice.value / total) * Math.PI * 2;
    const mid = start + angle / 2;
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.arc(cx, cy, radius, start, start + angle);
    ctx.fillStyle = slice.color;
    ctx.globalAlpha = hasData ? 1 : 0.55;
    ctx.fill();
    ctx.globalAlpha = 1;
    if (slice.value > 0) {
      const labelX = cx + Math.cos(mid) * (radius * 0.78);
      const labelY = cy + Math.sin(mid) * (radius * 0.78);
      const percentText = `${Math.round((slice.value / total) * 100)}%`;
      segments.push({
        cx,
        cy,
        radius,
        start,
        end: start + angle,
        text: `${slice.label}: ${slice.value} analiz (${percentText})`
      });
    }
    start += angle;
  });
  canvas.chartPoints = segments;
  ctx.beginPath();
  ctx.arc(cx, cy, radius * 0.58, 0, Math.PI * 2);
  ctx.fillStyle = "#11182c";
  ctx.fill();
  ctx.fillStyle = "#e5e7eb";
  ctx.font = "700 18px Arial";
  ctx.textAlign = "center";
  ctx.fillText(String(total), cx, cy + 6);
  ctx.textAlign = "left";
  ctx.font = "12px Arial";
  drawSlices.forEach((slice, index) => {
    const y = 34 + index * 24;
    ctx.fillStyle = slice.color;
    ctx.fillRect(width - 118, y - 10, 10, 10);
    ctx.fillStyle = "#aab6cc";
    ctx.fillText(`${slice.label}: ${slice.value}`, width - 100, y);
  });
  if (!hasData) drawEmptyHint(ctx, width, height, "Örnek dağılım");
}

function drawBarChart(canvas, labels, values) {
  const ctx = prepareCanvas(canvas);
  const { width, height } = canvas;
  drawChartFrame(ctx, width, height);
  const hasData = values.some((value) => value > 0);
  const drawLabels = hasData ? labels : ["8 kr.", "10 kr.", "12 kr.", "14 kr.", "16 kr.", "18 kr.", "20 kr."];
  const drawValues = hasData ? values : [3, 5, 8, 6, 10, 7, 4];
  const plot = getPlotArea(width, height);
  const max = Math.max(1, ...drawValues);
  const barWidth = plot.width / Math.max(1, drawValues.length);
  const bars = [];
  drawValues.forEach((value, index) => {
    const barHeight = (value / max) * plot.height;
    const x = plot.left + index * barWidth + 6;
    const y = plot.bottom - barHeight;
    const finalBarWidth = Math.max(16, barWidth - 12);
    ctx.fillStyle = hasData ? "#14b8a6" : "rgba(20, 184, 166, 0.45)";
    roundRect(ctx, x, y, finalBarWidth, barHeight, 6);
    ctx.fill();
    bars.push({
      x,
      y,
      width: finalBarWidth,
      height: barHeight,
      text: `${drawLabels[index]}: ${value} analiz`
    });
    ctx.fillStyle = "#aab6cc";
    ctx.font = "11px Arial";
    ctx.fillText(drawLabels[index], x, height - 10);
  });
  canvas.chartPoints = bars;
  if (!hasData) drawEmptyHint(ctx, width, height, "Örnek histogram");
}

function prepareCanvas(canvas) {
  const ratio = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  const width = Math.max(320, Math.round(rect.width));
  const height = Math.max(220, Math.round(rect.height));
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  canvas.style.width = `${width}px`;
  canvas.style.height = `${height}px`;
  const ctx = canvas.getContext("2d");
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, width, height);
  canvas.logicalWidth = width;
  canvas.logicalHeight = height;
  return ctx;
}

function getPlotArea(width, height) {
  return {
    left: 42,
    top: 22,
    right: width - 18,
    bottom: height - 34,
    width: width - 60,
    height: height - 58
  };
}

function drawChartFrame(ctx, width, height, axes = true) {
  const plot = getPlotArea(width, height);
  ctx.fillStyle = "#11182c";
  ctx.fillRect(0, 0, width, height);
  ctx.strokeStyle = "#22304f";
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = plot.top + (i / 4) * plot.height;
    ctx.beginPath();
    ctx.moveTo(plot.left, y);
    ctx.lineTo(plot.right, y);
    ctx.stroke();
  }
  if (!axes) return;
  ctx.beginPath();
  ctx.moveTo(plot.left, plot.top);
  ctx.lineTo(plot.left, plot.bottom);
  ctx.lineTo(plot.right, plot.bottom);
  ctx.stroke();
}

function drawBottomLabels(ctx, labels, plot) {
  ctx.fillStyle = "#8492aa";
  ctx.font = "11px Arial";
  ctx.textAlign = "center";
  labels.forEach((label, index) => {
    if (index % 5 !== 0 && index !== labels.length - 1) return;
    const x = plot.left + (index / Math.max(1, labels.length - 1)) * plot.width;
    ctx.fillText(label, x, plot.bottom + 18);
  });
  ctx.textAlign = "left";
}

function drawEmptyHint(ctx, width, height, text) {
  ctx.fillStyle = "rgba(15, 23, 42, 0.72)";
  roundRect(ctx, width / 2 - 145, 14, 290, 30, 8);
  ctx.fill();
  ctx.fillStyle = "#cbd5e1";
  ctx.font = "12px Arial";
  ctx.textAlign = "center";
  ctx.fillText(text, width / 2, 34);
  ctx.textAlign = "left";
}

function attachChartTooltip(canvas) {
  canvas.addEventListener("mousemove", (event) => {
    const hit = findChartHit(canvas, event);
    if (!hit) {
      hideChartTooltip();
      return;
    }
    els.chartTooltip.textContent = hit.text;
    els.chartTooltip.style.display = "block";
    els.chartTooltip.style.left = `${event.clientX + 12}px`;
    els.chartTooltip.style.top = `${event.clientY + 12}px`;
  });
  canvas.addEventListener("mouseleave", hideChartTooltip);
}

function findChartHit(canvas, event) {
  const items = canvas.chartPoints || [];
  if (!items.length) return null;
  const rect = canvas.getBoundingClientRect();
  const x = event.clientX - rect.left;
  const y = event.clientY - rect.top;

  for (const item of items) {
    if (item.start !== undefined) {
      const dx = x - item.cx;
      const dy = y - item.cy;
      const distance = Math.hypot(dx, dy);
      if (distance < item.radius * 0.58 || distance > item.radius) continue;
      let angle = Math.atan2(dy, dx);
      if (angle < -Math.PI / 2) angle += Math.PI * 2;
      const start = item.start < -Math.PI / 2 ? item.start + Math.PI * 2 : item.start;
      const end = item.end < start ? item.end + Math.PI * 2 : item.end;
      const normalized = angle < start ? angle + Math.PI * 2 : angle;
      if (normalized >= start && normalized <= end) return item;
    } else if (item.width !== undefined) {
      if (x >= item.x && x <= item.x + item.width && y >= item.y && y <= item.y + item.height) return item;
    } else {
      if (Math.hypot(x - item.x, y - item.y) <= item.radius) return item;
    }
  }
  return null;
}

function hideChartTooltip() {
  els.chartTooltip.style.display = "none";
}

function drawValueBadge(ctx, text, x, y) {
  ctx.save();
  ctx.font = "700 11px Arial";
  const paddingX = 7;
  const paddingY = 4;
  const metrics = ctx.measureText(text);
  const width = metrics.width + paddingX * 2;
  const height = 20;
  const left = Math.max(6, Math.min(x - width / 2, ctx.canvas.width - width - 6));
  const top = Math.max(6, y - height / 2);
  ctx.fillStyle = "rgba(15, 23, 42, 0.88)";
  roundRect(ctx, left, top, width, height, 6);
  ctx.fill();
  ctx.strokeStyle = "rgba(148, 163, 184, 0.35)";
  ctx.stroke();
  ctx.fillStyle = "#f8fafc";
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(text, left + width / 2, top + height / 2 + 0.5);
  ctx.restore();
}

function roundRect(ctx, x, y, width, height, radius) {
  const r = Math.min(radius, Math.abs(height) / 2, Math.abs(width) / 2);
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + width, y, x + width, y + height, r);
  ctx.arcTo(x + width, y + height, x, y + height, r);
  ctx.arcTo(x, y + height, x, y, r);
  ctx.arcTo(x, y, x + width, y, r);
  ctx.closePath();
}

async function setGeneratedPassword(value, source) {
  els.generatedPassword.value = value;
  const { score, entropy } = analyzePassword(value);
  const strength = getStrength(score);
  const crackTime = estimateCrackTime(entropy);
  els.generatedScore.textContent = `Puan: ${score}/100 • Entropi: ${entropy} bit • Kırılma: ${crackTime}`;
  els.generatedBar.style.width = `${score}%`;
  els.generatedBar.style.backgroundColor = strength.color;
  await recordAnalysis(value, source);
  if (session) await renderAnalytics();
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
  }[char]));
}

function escapeAttr(value) {
  return escapeHtml(value).replace(/"/g, "&quot;");
}

async function handlePasswordListClick(event) {
  const button = event.target.closest("button[data-action]");
  if (!button) return;
  const item = window.decryptedVaultItems.find((entry) => entry.id === button.dataset.id);
  if (!item) return;

  if ((button.dataset.action === "show" || button.dataset.action === "copy") && session.user.twoFactor) {
    openVaultTotpModal({ action: button.dataset.action, item, button });
    return;
  }

  await executeVaultAction(button.dataset.action, item, button);
}

async function executeVaultAction(action, item, button) {
  if (action === "show") {
    const target = $(`#value-${CSS.escape(item.id)}`);
    const hidden = target.textContent.includes("•");
    target.textContent = hidden ? item.plain.password : "••••••••••••";
    button.textContent = hidden ? "Gizle" : "Göster";
  }

  if (action === "copy") {
    await navigator.clipboard.writeText(item.plain.password);
    button.textContent = "Kopyalandı";
    setTimeout(() => { button.textContent = "Kopyala"; }, 1200);
  }

  if (action === "delete") {
    await storeDelete("passwords", item.id);
    await renderDashboard();
  }
}

function openVaultTotpModal(actionPayload) {
  pendingVaultAction = actionPayload;
  els.vaultTotpCode.value = "";
  els.vaultTotpMessage.textContent = "";
  els.totpModal.classList.remove("hidden");
  els.vaultTotpCode.focus();
}

function closeVaultTotpModal() {
  pendingVaultAction = null;
  els.totpModal.classList.add("hidden");
}

async function confirmVaultTotp() {
  if (!pendingVaultAction) return;
  if (!await verifyTotp(session.user.totpSecret, els.vaultTotpCode.value)) {
    els.vaultTotpMessage.textContent = "Google Authenticator kodu hatalı.";
    els.vaultTotpMessage.className = "message error";
    return;
  }
  const { action, item, button } = pendingVaultAction;
  closeVaultTotpModal();
  await executeVaultAction(action, item, button);
}

function logout() {
  session = null;
  window.decryptedVaultItems = [];
  closeVaultTotpModal();
  els.dashboardView.classList.add("hidden");
  els.authView.classList.remove("hidden");
  setMode("login");
}

function initEvents() {
  els.registerTab.addEventListener("click", () => setMode("register"));
  els.loginTab.addEventListener("click", () => setMode("login"));
  els.themeToggle.addEventListener("click", () => applyTheme(document.body.classList.contains("dark") ? "light" : "dark"));
  els.registerForm.addEventListener("submit", registerUser);
  els.loginForm.addEventListener("submit", loginUser);
  els.vaultForm.addEventListener("submit", saveVaultPassword);
  els.passwordList.addEventListener("click", handlePasswordListClick);
  els.lockVault.addEventListener("click", logout);
  els.closeAlert.addEventListener("click", () => els.oldPasswordAlert.classList.add("hidden"));
  els.cancelTotp.addEventListener("click", closeVaultTotpModal);
  els.confirmTotp.addEventListener("click", confirmVaultTotp);
  els.forgotPasswordButton.addEventListener("click", openForgotPasswordModal);
  els.forgotShowQr.addEventListener("click", showQrSidePanel);
  els.cancelForgotPassword.addEventListener("click", closeForgotPasswordModal);
  els.forgotPasswordForm.addEventListener("submit", handleForgotPasswordReset);
  els.sidePanelClose.addEventListener("click", closeQrSidePanel);
  els.vaultTotpCode.addEventListener("keydown", (event) => {
    if (event.key === "Enter") confirmVaultTotp();
  });
  els.password.addEventListener("input", updateAnalysis);
  els.confirmPassword.addEventListener("input", updatePasswordMatch);
  els.twoFactorEnabled.addEventListener("change", updateTotpSetupPreview);
  els.aiAnalysisButton.addEventListener("click", addAICommentToAnalysis);
  $("#email").addEventListener("input", updateTotpSetupPreview);
  els.togglePassword.addEventListener("click", () => {
    const isHidden = els.password.type === "password";
    els.password.type = isHidden ? "text" : "password";
    els.confirmPassword.type = isHidden ? "text" : "password";
    els.togglePassword.textContent = isHidden ? "Gizle" : "Göster";
  });
  els.generatePassword.addEventListener("click", () => {
    const password = generateStrongPassword();
    els.password.value = password;
    els.confirmPassword.value = password;
    updateAnalysis();
  });
  els.generateVaultPassword.addEventListener("click", () => {
    $("#sitePassword").value = generateStrongPassword();
  });
  els.randomGenerator.addEventListener("click", () => setGeneratedPassword(generateStrongPassword(), "generator"));
  els.passphraseGenerator.addEventListener("click", () => setGeneratedPassword(generatePassphrase(), "passphrase"));
  [els.dailyChart, els.strengthChart, els.lengthChart].forEach(attachChartTooltip);
}

async function init() {
  applyTheme(localStorage.getItem(themeKey) || "light");
  if (!window.crypto?.subtle || !window.indexedDB) {
    els.cryptoWarning.classList.remove("hidden");
    return;
  }
  db = await openDb();
  initEvents();
  updateAnalysis();
}

init().catch((error) => {
  console.error(error);
  els.cryptoWarning.textContent = "Uygulama başlatılırken hata oluştu.";
  els.cryptoWarning.classList.remove("hidden");
});
