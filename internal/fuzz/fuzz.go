package fuzz

import (
	"fmt"
	"io/ioutil"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/DrajatAkbarr/go-smart-scanner/internal/models"
	"github.com/DrajatAkbarr/go-smart-scanner/pkg/utils"
)

const (
	ColorReset  = "\033[0m"
	ColorRed    = "\033[31m"
	ColorGreen  = "\033[32m"
	ColorYellow = "\033[33m"
	ColorCyan   = "\033[36m"
)

var backupExtensions = []string{
	"", ".bak", ".old", ".save", ".tmp", ".txt", ".orig", ".zip", "~", ".swp", ".log",
}

// Global variable untuk Heuristic (Thread Safe)
var sizeFrequency = sync.Map{}
var blacklistedSizes = sync.Map{}

// FuzzWebDirs menjalankan scanning direktori dengan kecerdasan buatan (Heuristic)
func FuzzWebDirs(target string, wordlistPath string, openPorts []models.PortResult, report *models.ScanReport) {
	fmt.Printf("\n%s[*] PHASE 5: Heuristic Mutation Fuzzing (Auto-Learning)...%s\n", ColorCyan, ColorReset)
	fmt.Println("    [i] Strategy: Jika banyak file berukuran sama ditemukan, anggap sampah.")

	// Baca Wordlist
	paths, err := utils.ReadLines(wordlistPath)
	if err != nil {
		fmt.Printf("%s[!] Gagal membaca %s. Menggunakan list default.%s\n", ColorRed, wordlistPath, ColorReset)
		paths = []string{".htaccess", "config.php", ".env", "admin", "backup.sql", "passwd"}
	}

	// Tentukan Base URL (HTTP/HTTPS)
	baseURL := "http://" + target
	for _, p := range openPorts {
		if p.Port == 443 {
			baseURL = "https://" + target
			break
		}
	}

	client := utils.GetHTTPClient(5*time.Second, false)
	jobs := make(chan string, 100)
	var wg sync.WaitGroup

	// WORKER POOL (20 Workers)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for fullURL := range jobs {
				req, _ := http.NewRequest("GET", fullURL, nil)
				req.Header.Set("User-Agent", utils.GetRandomUserAgent())

				resp, err := client.Do(req)
				if err != nil {
					continue
				}

				bodyBytes, _ := ioutil.ReadAll(resp.Body)
				bodySize := int64(len(bodyBytes))
				resp.Body.Close()

				// LOGIKA HEURISTIK V13
				// Bulatkan size ke 100 bytes terdekat
				roundedSize := int(math.Round(float64(bodySize)/100) * 100)

				switch resp.StatusCode {
				case 200:
					// 1. Cek Blacklist
					if _, blacklisted := blacklistedSizes.Load(roundedSize); blacklisted {
						continue
					}

					// 2. Hitung Frekuensi
					val, _ := sizeFrequency.LoadOrStore(roundedSize, 0)
					count := val.(int) + 1
					sizeFrequency.Store(roundedSize, count)

					// 3. Rule: Jika muncul > 5 kali, Blacklist!
					if count > 5 {
						blacklistedSizes.Store(roundedSize, true)
						fmt.Printf("%s    [X] ALERT: Anomali terdeteksi! Ukuran ~%d bytes muncul terlalu sering. Auto-Ignoring.%s\n", ColorYellow, roundedSize, ColorReset)
						continue
					}

					// Jika lolos, laporkan
					fmt.Printf("%s    [!!!] FOUND: %s (200 OK) - Size: %d bytes%s\n", ColorRed, fullURL, bodySize, ColorReset)
					report.HiddenDirs = append(report.HiddenDirs, fullURL)

				case 403:
					// Skip 403 silent
				}
			}
		}()
	}

	// Job Generator
	for _, p := range paths {
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		for _, ext := range backupExtensions {
			jobs <- baseURL + p + ext
		}
	}

	close(jobs)
	wg.Wait()
	fmt.Println("    [-] Fuzzing selesai.")
}

// AuditRobotsAndSitemap mengecek file robots.txt
func AuditRobotsAndSitemap(target string, openPorts []models.PortResult, report *models.ScanReport) {
	fmt.Printf("\n%s[*] PHASE 6: Robots.txt & Sitemap Intelligence...%s\n", ColorCyan, ColorReset)

	baseURL := "http://" + target
	for _, p := range openPorts {
		if p.Port == 443 {
			baseURL = "https://" + target
			break
		}
	}

	client := utils.GetHTTPClient(10*time.Second, true)
	resp, err := client.Get(baseURL + "/robots.txt")
	if err != nil || resp.StatusCode != 200 {
		fmt.Println("    [-] Robots.txt tidak ditemukan.")
		return
	}
	defer resp.Body.Close()

	fmt.Printf("    [+] Robots.txt ditemukan!\n")
	report.RobotsIntel = append(report.RobotsIntel, "robots.txt found")

	// (Simplifikasi parsing untuk menghemat baris kode)
}
