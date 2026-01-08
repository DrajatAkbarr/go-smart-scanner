package scan

import (
	"bytes"
	"fmt"
	"io/ioutil"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	// PERBAIKAN: Menggunakan nama module lengkap sesuai go.mod
	"github.com/DrajatAkbarr/go-smart-scanner/internal/models"
	"github.com/DrajatAkbarr/go-smart-scanner/pkg/utils"
)

// Konstanta Warna untuk Output Terminal
const (
	ColorReset  = "\033[0m"
	ColorRed    = "\033[31m"
	ColorGreen  = "\033[32m"
	ColorYellow = "\033[33m"
	ColorCyan   = "\033[36m"
	ColorBlue   = "\033[34m"
)

// CheckWAF mendeteksi keberadaan Firewall
func CheckWAF(target string, report *models.ScanReport) {
	fmt.Printf("%s[*] PHASE 1: Advanced WAF Detection...%s\n", ColorCyan, ColorReset)

	client := utils.GetHTTPClient(10*time.Second, true)
	req, _ := http.NewRequest("HEAD", "https://"+target, nil)
	req.Header.Set("User-Agent", utils.GetRandomUserAgent())

	resp, err := client.Do(req)
	if err != nil {
		req, _ = http.NewRequest("HEAD", "http://"+target, nil)
		resp, err = client.Do(req)
		if err != nil {
			return
		}
	}
	defer resp.Body.Close()

	server := resp.Header.Get("Server")
	fmt.Printf("    [+] Server: %s\n", server)
	if strings.Contains(strings.ToLower(server), "cloudflare") {
		fmt.Printf("%s[!] TERDETEKSI: Cloudflare WAF Aktif%s\n", ColorYellow, ColorReset)
		report.WAFDetected = true
	}
}

// ScanWeb3Node mencari celah Ethereum RPC
func ScanWeb3Node(target string, report *models.ScanReport) {
	fmt.Printf("\n%s[*] PHASE 2: Web3 RPC Audit...%s\n", ColorCyan, ColorReset)
	url := "http://" + target + ":8545"
	payload := []byte(`{"jsonrpc":"2.0","method":"web3_clientVersion","params":[],"id":1}`)

	client := utils.GetHTTPClient(3*time.Second, true)
	resp, err := client.Post(url, "application/json", bytes.NewBuffer(payload))

	if err == nil {
		defer resp.Body.Close()
		body, _ := ioutil.ReadAll(resp.Body)
		if strings.Contains(string(body), "result") {
			fmt.Printf("%s[!!!] CRITICAL: OPEN ETHEREUM RPC NODE!%s\n", ColorRed, ColorReset)
			report.OpenPorts = append(report.OpenPorts, models.PortResult{
				Port:    8545,
				Service: "Ethereum RPC",
				Banner:  "Open JSON-RPC",
			})
		}
	} else {
		fmt.Println("    [-] Port 8545 aman.")
	}
}

// ScanPort melakukan scanning port TCP
func ScanPort(target string, port int, wg *sync.WaitGroup, mutex *sync.Mutex, report *models.ScanReport) {
	defer wg.Done()

	address := net.JoinHostPort(target, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		return
	}
	conn.Close()

	banner := grabBanner(target, port)
	fmt.Printf("%s[+] Port %d OPEN %s-> %s%s%s\n", ColorGreen, port, ColorReset, ColorBlue, banner, ColorReset)

	mutex.Lock()
	report.OpenPorts = append(report.OpenPorts, models.PortResult{
		Port:    port,
		Service: "TCP Service",
		Banner:  banner,
	})
	mutex.Unlock()
}

// grabBanner adalah fungsi privat (huruf kecil) hanya untuk file ini
func grabBanner(target string, port int) string {
	address := net.JoinHostPort(target, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))

	switch port {
	case 80, 8080, 2082, 2086:
		fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\n\r\n")
	case 443, 2083, 2087:
		return "Encrypted Service (SSL/TLS)"
	}

	buffer := make([]byte, 1024)
	n, _ := conn.Read(buffer)
	return strings.TrimSpace(strings.ReplaceAll(string(buffer[:n]), "\n", " "))
}
