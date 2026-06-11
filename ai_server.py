#!/usr/bin/env python3
"""
AI Security Comment Server - Connects to Ollama LLM
Runs on http://localhost:8001
"""

import json
import http.server
import socketserver
import urllib.request
import urllib.error
from urllib.parse import parse_qs, urlparse

PORT = 8001
OLLAMA_URL = "http://localhost:11434/api/generate"

class AIRequestHandler(http.server.SimpleHTTPRequestHandler):
    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_POST(self):
        """Handle POST requests for AI analysis"""
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length).decode("utf-8")
        
        try:
            data = json.loads(body)
            password = data.get("password", "")
            analysis = data.get("analysis", {})
            
            if not password:
                self.send_error(400, "Password required")
                return
            
            # Generate AI comment using Ollama
            ai_comment = self.get_ai_comment(password, analysis)
            
            response = {
                "success": True,
                "comment": ai_comment,
                "password_length": len(password)
            }
            
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(json.dumps(response).encode("utf-8"))
            
        except Exception as e:
            print(f"Error: {e}")
            self.send_error(500, str(e))

    def do_GET(self):
        """Handle GET requests for health check"""
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            response = {"status": "ok", "ollama": self.check_ollama()}
            self.wfile.write(json.dumps(response).encode("utf-8"))
        else:
            self.send_error(404)

    def check_ollama(self):
        """Check if Ollama is running"""
        try:
            urllib.request.urlopen(OLLAMA_URL, timeout=2)
            return "connected"
        except:
            return "offline"

    def get_ai_comment(self, password, analysis):
        """Get AI-generated security comment from Ollama"""
        score = analysis.get("score", 0)
        entropy = analysis.get("entropy", 0)
        results = analysis.get("results", {})
        
        prompt = f"""Analyze this password from a security perspective and provide ONE concise security comment in Turkish (max 1 sentence, 10-20 words). Be specific and helpful.

Password strength score: {score}/100
Entropy: {entropy:.1f} bits
Has uppercase: {results.get('upper', False)}
Has lowercase: {results.get('lower', False)}
Has numbers: {results.get('number', False)}
Has symbols: {results.get('symbol', False)}
Is common password: {results.get('common', False)}
Password length: {len(password)}

Provide ONLY the security comment in Turkish, nothing else. Start with an emoji if relevant."""

        try:
            req = urllib.request.Request(
                OLLAMA_URL,
                data=json.dumps({
                    "model": "mistral",
                    "prompt": prompt,
                    "stream": False,
                    "temperature": 0.3
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"}
            )
            
            with urllib.request.urlopen(req, timeout=15) as response:
                result = json.loads(response.read().decode("utf-8"))
                comment = result.get("response", "").strip()
                
                # Clean up response if it's too long
                if len(comment) > 150:
                    comment = comment[:150] + "..."
                
                return comment if comment else "AI analiz yapılamadı."
                
        except urllib.error.URLError:
            return "⚠️ Ollama bağlantısı yok - sadece kural tabanı analiz kullanılıyor."
        except Exception as e:
            print(f"Ollama error: {e}")
            return f"AI hatası: {str(e)[:50]}"

    def log_message(self, format, *args):
        """Suppress request logging"""
        pass

if __name__ == "__main__":
    try:
        with socketserver.TCPServer(("", PORT), AIRequestHandler) as httpd:
            print(f"✅ AI Server çalışıyor: http://localhost:{PORT}")
            print(f"   Ollama bağlantısı: {OLLAMA_URL}")
            print(f"   Ctrl+C ile durdur")
            httpd.serve_forever()
    except OSError as e:
        print(f"❌ Port {PORT} zaten kullanımda: {e}")
        print(f"   Başka bir terminal'de çalıştırılmış olabilir.")
