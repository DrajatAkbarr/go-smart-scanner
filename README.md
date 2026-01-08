# Go Smart Scanner V14

Scanner keamanan modular berbasis Golang dengan fitur Heuristic Fuzzing & WAF Detection.

## Fitur

- WAF Detection (Cloudflare)
- Web3 RPC Audit
- MySQL Brute Force (Low & Slow)
- Heuristic Directory Fuzzing (Anti False Positive)

## Instalasi

1. Clone repo ini.
2. Jalankan `go mod tidy`

## Cara Pakai

Jalankan perintah berikut dari root folder:

```bash
go run cmd/scanner/main.go -t <TARGET_IP> -w <THREADS>
```
