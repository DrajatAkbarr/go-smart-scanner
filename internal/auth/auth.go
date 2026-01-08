package auth

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/DrajatAkbarr/go-smart-scanner/internal/models"
	_ "github.com/go-sql-driver/mysql" // Driver MySQL
)

const (
	ColorReset = "\033[0m"
	ColorRed   = "\033[31m"
	ColorCyan  = "\033[36m"
)

var commonPasswords = []string{"", "root", "admin", "123456", "password", "toor"}

// AuditMySQLAuth mencoba login ke database dengan password lemah
func AuditMySQLAuth(target string, port int, report *models.ScanReport) {
	fmt.Printf("\n%s[*] PHASE 4: MySQL Auth Audit (Low & Slow)...%s\n", ColorCyan, ColorReset)

	for _, pass := range commonPasswords {
		user := "root"
		// Set timeout agar tidak hang
		dsn := fmt.Sprintf("%s:%s@tcp(%s:%d)/?timeout=2s", user, pass, target, port)

		db, err := sql.Open("mysql", dsn)
		if err != nil {
			continue
		}

		// Coba Ping (Login)
		err = db.Ping()
		db.Close()

		if err == nil {
			msg := fmt.Sprintf("Weak MySQL Credentials! User: '%s' Pass: '%s'", user, pass)
			fmt.Printf("%s    [!!!] BINGO: %s%s\n", ColorRed, msg, ColorReset)

			report.Vulns = append(report.Vulns, msg)
			return
		}

		// Delay agar tidak dianggap DDoS
		time.Sleep(1000 * time.Millisecond)
	}
	fmt.Println("    [-] Auth audit selesai. Aman.")
}
