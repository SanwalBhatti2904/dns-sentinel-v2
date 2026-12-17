package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"dns-sentinel/internal/api"
	"dns-sentinel/internal/config"
	"dns-sentinel/internal/database"
	"dns-sentinel/internal/dns"
	"dns-sentinel/internal/intelligence"
	"dns-sentinel/internal/logger"
	"dns-sentinel/internal/monitoring"
	"dns-sentinel/internal/notify"
	"dns-sentinel/internal/pcap"
	"dns-sentinel/internal/security"
)

const version = "2.0.0"

func printHelp() {
	helpText := `DNS Sentinel - Advanced DNS Intelligence & Monitoring Engine

Usage:
  dns-sentinel <command> [options]

Commands:
  version     Show application version
  help        Show this help message
  lookup      Perform a single DNS lookup
  analyze     Perform domain intelligence and security analysis
  monitor     Manage DNS monitoring profiles
  pcap        Analyze offline PCAP files for DNS traffic
  serve       Start the HTTP API server for the web dashboard

Global Options:
  --log-level  Log level (debug, info, warn, error). Default: info

Serve Options:
  --port             Port to listen on. Default: 8080
  --host             Address to bind. Default: 127.0.0.1 (loopback only)
  --no-monitor       Do not start the background monitoring scheduler
  --monitor-workers  Monitoring worker pool size (1-8). Default: 2

Monitor Subcommands:
  monitor add <domain> [--type A] [--server 1.1.1.1] [--interval 300]
  monitor list | pause <id> | resume <id> | remove <id> | start

Examples:
  dns-sentinel lookup example.com --type MX
  dns-sentinel analyze example.com --dkim-selector google
  dns-sentinel monitor add example.com --type A --interval 60
  dns-sentinel pcap analyze capture.pcap --verbose
  dns-sentinel serve --port 8080 --log-level debug
  dns-sentinel monitor pause 3
`
	fmt.Println(helpText)
}

// enterProjectRoot makes the program work when started from another directory
// (a desktop shortcut, a Windows double-click, a service): if ./web is not in
// the current directory but sits next to the executable, switch to that
// directory so web assets, ./data and ./bin resolve as documented.
// A relative capture path given to "pcap analyze" is made absolute first.
func enterProjectRoot(args []string) []string {
	if st, err := os.Stat(filepath.Join("web", "templates")); err == nil && st.IsDir() {
		return args
	}
	exe, err := os.Executable()
	if err != nil {
		return args
	}
	dir := filepath.Dir(exe)
	for _, root := range []string{dir, filepath.Dir(dir)} {
		if st, err := os.Stat(filepath.Join(root, "web", "templates")); err == nil && st.IsDir() {
			for i := 0; i+2 < len(args); i++ {
				if args[i] == "pcap" && args[i+1] == "analyze" && !filepath.IsAbs(args[i+2]) {
					if abs, err := filepath.Abs(args[i+2]); err == nil {
						args[i+2] = abs
					}
				}
			}
			os.Chdir(root)
			return args
		}
	}
	return args
}

func main() {
	os.Args = enterProjectRoot(os.Args)
	// Check for global flags before command
	logLevel := "info"
	for i, arg := range os.Args {
		if arg == "--log-level" && i+1 < len(os.Args) {
			logLevel = os.Args[i+1]
			// Remove from args
			os.Args = append(os.Args[:i], os.Args[i+2:]...)
			break
		}
	}

	logger.Init(logLevel, os.Stdout)

	if len(os.Args) < 2 {
		printHelp()
		os.Exit(0)
	}

	command := os.Args[1]

	switch command {
	case "version":
		fmt.Printf("DNS Sentinel v%s\n", version)
		os.Exit(0)
	case "help":
		printHelp()
		os.Exit(0)
	case "lookup":
		handleLookup(os.Args[2:])
	case "analyze":
		handleAnalyze(os.Args[2:])
	case "monitor":
		handleMonitor(os.Args[2:])
	case "pcap":
		handlePcap(os.Args[2:])
	case "serve":
		handleServe(os.Args[2:])
	default:
		logger.Error("Unknown command: %s", command)
		printHelp()
		os.Exit(1)
	}
}

func getDB() *database.DB {
	cfg := config.DefaultConfig()
	db, err := database.NewDB(cfg)
	if err != nil {
		logger.Error("Fatal: Could not initialize database: %v", err)
		fmt.Printf("[!] Fatal: Could not initialize database: %v\n", err)
		os.Exit(1)
	}
	return db
}

func handleLookup(args []string) {
	if len(args) < 1 {
		logger.Error("Domain is required for lookup")
		fmt.Println("Error: domain is required for lookup.")
		os.Exit(1)
	}

	domain := args[0]
	fs := flag.NewFlagSet("lookup", flag.ExitOnError)
	qType := fs.String("type", "A", "Record type")
	server := fs.String("server", "1.1.1.1", "DNS server")
	timeoutStr := fs.String("timeout", "3s", "Query timeout")
	retries := fs.Int("retries", 2, "Number of retries")
	fs.Parse(args[1:])

	timeout, err := time.ParseDuration(*timeoutStr)
	if err != nil {
		logger.Error("Invalid timeout format: %s", *timeoutStr)
		fmt.Printf("Invalid timeout format: %v\n", err)
		os.Exit(1)
	}

	logger.Info("Resolving %s (%s) via %s", domain, *qType, *server)
	fmt.Printf("[*] Resolving %s (%s) via %s...\n", domain, *qType, *server)

	res := dns.Resolve(domain, *qType, *server, timeout, *retries)

	if res.Err != nil {
		logger.Error("DNS resolution failed: %v", res.Err)
		fmt.Printf("[!] Error: %v\n", res.Err)
		os.Exit(1)
	}

	logger.Info("Resolution successful: %s (latency: %v)", res.Rcode, res.Latency)
	fmt.Printf("[+] Success: %s\n", res.Rcode)
	fmt.Printf("    Latency: %v\n", res.Latency)
	fmt.Printf("    Records (%d):\n", len(res.Records))

	if len(res.Records) == 0 {
		fmt.Println("    (No records found)")
	} else {
		for _, rec := range res.Records {
			fmt.Printf("      - %s\n", rec)
		}
	}

	db := getDB()
	defer db.CloseDB()

	recordsStr := strings.Join(res.Records, " | ")
	if _, err := db.Exec(`INSERT INTO scan_history (domain, query_type, server, latency_ms, rcode, records, source, scanned_at) VALUES (?, ?, ?, ?, ?, ?, 'cli', ?)`,
		domain, res.QueryType, res.Server, res.Latency.Milliseconds(), res.Rcode, recordsStr, database.NowTS()); err != nil {
		logger.Warn("Failed to log scan to database: %v", err)
	} else {
		logger.Debug("Scan logged to database")
	}
}

func handleAnalyze(args []string) {
	if len(args) < 1 {
		logger.Error("Domain is required for analysis")
		fmt.Println("Error: domain is required for analysis.")
		os.Exit(1)
	}

	domain := args[0]
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	server := fs.String("server", "1.1.1.1", "DNS server")
	timeoutStr := fs.String("timeout", "3s", "Query timeout")
	retries := fs.Int("retries", 2, "Number of retries")
	dkimSelector := fs.String("dkim-selector", "", "DKIM selector")
	fs.Parse(args[1:])

	timeout, err := time.ParseDuration(*timeoutStr)
	if err != nil {
		logger.Error("Invalid timeout format: %s", *timeoutStr)
		fmt.Printf("Invalid timeout format: %v\n", err)
		os.Exit(1)
	}

	logger.Info("Gathering intelligence for %s", domain)
	fmt.Printf("[*] Gathering intelligence for %s...\n", domain)

	overview, _ := intelligence.GatherIntelligence(domain, *server, timeout, *retries)

	fmt.Printf("\n--- Domain Intelligence: %s ---\n", overview.Domain)
	fmt.Printf("Nameservers (%d)\nMail Servers (%d)\nDNSSEC Present: %v\n",
		len(overview.Nameservers), len(overview.MailServers), overview.HasDNSSEC)

	logger.Info("Running security analysis for %s", domain)
	fmt.Printf("\n[*] Running security analysis...\n")

	report := security.AnalyzeSecurity(domain, *dkimSelector, *server, timeout, *retries)

	for _, f := range report.Findings {
		var tag string
		switch f.Severity {
		case security.SeverityConfirmedIssue:
			tag = "[CRITICAL]"
			logger.Warn("Security finding: %s - %s", f.Category, f.Description)
		case security.SeverityPotentialConcern:
			tag = "[WARNING] "
			logger.Warn("Security warning: %s - %s", f.Category, f.Description)
		case security.SeverityInformational:
			tag = "[INFO]    "
			logger.Info("Security info: %s - %s", f.Category, f.Description)
		case security.SeverityUnableToVerify:
			tag = "[UNKNOWN] "
			logger.Debug("Security unknown: %s - %s", f.Category, f.Description)
		}
		fmt.Printf("\n%s %s\n   Desc: %s\n", tag, f.Category, f.Description)
		if f.Evidence != "" {
			fmt.Printf("   Evidence: %s\n", f.Evidence)
		}
		fmt.Printf("   Fix:  %s\n", f.Remediation)
	}

	if report.Score != nil {
		note := ""
		if report.Score.Partial {
			note = fmt.Sprintf(" (partial: %d of %d categories evaluated)", report.Score.Evaluated, report.Score.Total)
		}
		fmt.Printf("\nPosture score: %d/100, grade %s%s\n", report.Score.Value, report.Score.Grade, note)
	}

	// Store the result so it appears in the dashboard (best effort).
	db := getDB()
	defer db.CloseDB()
	inv := &database.Investigation{
		Domain: overview.Domain, Kind: "security", Resolver: *server, DKIMSelector: *dkimSelector,
		RecordTypes: []string{}, Records: []database.RecordSet{},
	}
	for _, f := range report.Findings {
		inv.Findings = append(inv.Findings, database.FindingRow{
			Domain: overview.Domain, Severity: string(f.Severity), Category: f.Category,
			Description: f.Description, Evidence: f.Evidence, Remediation: f.Remediation,
		})
	}
	if report.Score != nil {
		sc, cov := report.Score.Value, report.Score.Coverage
		inv.Score, inv.Coverage, inv.Grade = &sc, &cov, report.Score.Grade
	}
	if _, err := db.SaveInvestigation(inv); err != nil {
		logger.Warn("Failed to store analysis in database: %v", err)
	}
}

func handleMonitor(args []string) {
	if len(args) < 1 {
		fmt.Println("Usage: dns-sentinel monitor <add|list|pause|resume|remove|start> [options]")
		os.Exit(1)
	}

	subcmd := args[0]
	db := getDB()
	defer db.CloseDB()

	switch subcmd {
	case "add":
		fs := flag.NewFlagSet("add", flag.ExitOnError)
		qType := fs.String("type", "A", "Record type")
		server := fs.String("server", "1.1.1.1", "DNS server")
		interval := fs.Int("interval", 300, "Check interval in seconds")
		// Allow the domain before or after the flags.
		domainArg := ""
		rest := args[1:]
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			domainArg, rest = rest[0], rest[1:]
		}
		fs.Parse(rest)
		if domainArg == "" && len(fs.Args()) > 0 {
			domainArg = fs.Args()[0]
		}
		if domainArg == "" {
			logger.Error("Domain is required for monitor add")
			fmt.Println("Error: domain is required.")
			os.Exit(1)
		}

		p, err := monitoring.Create(db, domainArg, *qType, *server, *interval)
		if err != nil {
			logger.Error("Failed to add monitoring profile: %v", err)
			fmt.Printf("[!] Failed to add profile: %v\n", err)
			os.Exit(1)
		}
		logger.Info("Added monitoring profile for %s (%s) every %ds", p.Domain, p.Type, p.IntervalSeconds)
		fmt.Printf("[+] Added monitoring profile #%d for %s (%s) every %ds\n", p.ID, p.Domain, p.Type, p.IntervalSeconds)

	case "list":
		profiles, err := monitoring.List(db)
		if err != nil {
			logger.Error("Failed to list monitoring profiles: %v", err)
			fmt.Printf("[!] Failed to list profiles: %v\n", err)
			return
		}

		fmt.Println("\n--- Monitoring Profiles ---")
		fmt.Printf("%-4s %-30s %-8s %-15s %-10s %s\n", "ID", "DOMAIN", "TYPE", "SERVER", "INTERVAL", "STATUS")
		fmt.Println(strings.Repeat("-", 84))
		for i := len(profiles) - 1; i >= 0; i-- {
			p := profiles[i]
			status := "ACTIVE"
			if !p.Active {
				status = "PAUSED"
			}
			fmt.Printf("%-4d %-30s %-8s %-15s %-10s %s\n", p.ID, p.Domain, p.Type, p.Server, fmt.Sprintf("%ds", p.IntervalSeconds), status)
		}
		fmt.Println()

	case "pause", "resume", "remove":
		if len(args) < 2 {
			fmt.Printf("Usage: dns-sentinel monitor %s <id>\n", subcmd)
			os.Exit(1)
		}
		id, convErr := strconv.Atoi(args[1])
		if convErr != nil || id < 1 {
			fmt.Println("Error: id must be a positive integer (see 'monitor list').")
			os.Exit(1)
		}
		var opErr error
		switch subcmd {
		case "pause":
			opErr = monitoring.SetActive(db, id, false)
		case "resume":
			opErr = monitoring.SetActive(db, id, true)
		default:
			opErr = monitoring.Delete(db, id)
		}
		if opErr != nil {
			fmt.Printf("[!] %v\n", opErr)
			os.Exit(1)
		}
		fmt.Printf("[+] Profile #%d: %s done\n", id, subcmd)

	case "start":
		cfg := config.DefaultConfig()
		manager := monitoring.NewManager(db, cfg, 2)
		manager.SetAlertHook(notify.New(db).Notify)

		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

		logger.Info("Starting monitoring engine")
		manager.Start()
		fmt.Println("[*] Monitoring engine started. Press Ctrl+C to stop.")

		<-sigChan
		logger.Info("Shutdown signal received, stopping monitoring engine")
		fmt.Println("\n[*] Shutdown signal received.")
		manager.Stop()

	default:
		logger.Error("Unknown monitor command: %s", subcmd)
		fmt.Printf("Unknown monitor command: %s\n", subcmd)
		os.Exit(1)
	}
}

func handlePcap(args []string) {
	if len(args) < 1 {
		fmt.Println("Usage: dns-sentinel pcap analyze <file.pcap> [--verbose]")
		os.Exit(1)
	}

	subcmd := args[0]
	if subcmd != "analyze" {
		fmt.Println("Usage: dns-sentinel pcap analyze <file.pcap> [--verbose]")
		os.Exit(1)
	}

	if len(args) < 2 {
		logger.Error("PCAP file path is required")
		fmt.Println("Error: PCAP file path is required.")
		os.Exit(1)
	}

	pcapPath := args[1]
	verbose := false
	for _, arg := range args[2:] {
		if arg == "--verbose" || arg == "-v" {
			verbose = true
		}
	}

	workerPath := pcap.DefaultWorkerPath()
	if wp := os.Getenv("DNS_SENTINEL_PCAP_WORKER"); wp != "" {
		workerPath = wp
	}

	logger.Info("Analyzing PCAP file: %s", pcapPath)
	fmt.Printf("[*] Analyzing PCAP file: %s\n", pcapPath)
	fmt.Printf("[*] Using worker: %s\n", workerPath)

	summary, err := pcap.Analyze(pcapPath, workerPath, verbose)
	if err != nil {
		logger.Error("PCAP analysis failed: %v", err)
		fmt.Printf("[!] Error: %v\n", err)
		os.Exit(1)
	}

	logger.Info("PCAP analysis complete: %d packets, %d DNS messages", summary.PacketsSeen, summary.DnsMessages)
	fmt.Println("\n--- PCAP Analysis Summary ---")
	fmt.Printf("File:          %s\n", summary.File)
	fmt.Printf("Packets Seen:  %d\n", summary.PacketsSeen)
	fmt.Printf("DNS Messages:  %d\n", summary.DnsMessages)
	fmt.Printf("Parse Errors:  %d\n", summary.ParseErrors)

	if verbose && len(summary.Events) > 0 {
		fmt.Println("\n--- DNS Events (Sample) ---")
		limit := 10
		if len(summary.Events) < limit {
			limit = len(summary.Events)
		}
		for i := 0; i < limit; i++ {
			ev := summary.Events[i]
			fmt.Printf("- [%s] %s -> %s (%s) | ID: %d, Q: %s (%s)\n",
				ev.Event,
				ptrToString(ev.SrcIP),
				ptrToString(ev.DstIP),
				ptrToString(ev.Transport),
				ptrToUint16(ev.DnsID),
				ptrToString(ev.Qname),
				ptrToString(ev.Qtype),
			)
		}
		if len(summary.Events) > 10 {
			fmt.Printf("... and %d more events\n", len(summary.Events)-10)
		}
	}
}

func handleServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	port := fs.String("port", "8080", "Port to listen on")
	host := fs.String("host", "127.0.0.1", "Address to bind")
	noMonitor := fs.Bool("no-monitor", false, "Disable the background monitoring scheduler")
	workers := fs.Int("monitor-workers", 2, "Monitoring worker pool size (1-8)")
	fs.Parse(args)

	if *workers < 1 || *workers > 8 {
		fmt.Println("Error: --monitor-workers must be between 1 and 8.")
		os.Exit(1)
	}
	if n, err := strconv.Atoi(*port); err != nil || n < 1 || n > 65535 {
		fmt.Println("Error: --port must be a number between 1 and 65535.")
		os.Exit(1)
	}

	db := getDB()
	defer db.CloseDB()

	server := api.NewServer(db, *port)
	server.SetVersion(version)
	server.SetHost(*host)

	var manager *monitoring.Manager
	if !*noMonitor {
		manager = monitoring.NewManager(db, config.DefaultConfig(), *workers)
		manager.SetAlertHook(server.Notifier().Notify)
		server.SetMonitor(manager)
		manager.Start()
	}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	done := make(chan struct{})
	go func() {
		<-sigChan
		logger.Info("Shutdown signal received, stopping API server")
		fmt.Println("\n[*] Shutdown signal received. Stopping API server...")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		server.Shutdown(ctx)
		close(done)
	}()

	if err := server.Start(); err != nil {
		logger.Error("API server failed: %v", err)
		fmt.Printf("[!] Fatal: API server failed: %v\n", err)
		if manager != nil {
			manager.Stop()
		}
		db.CloseDB()
		os.Exit(1)
	}
	<-done
	if manager != nil {
		manager.Stop()
	}
}

func ptrToString(s *string) string {
	if s == nil {
		return "N/A"
	}
	return *s
}

func ptrToUint16(v *uint16) uint16 {
	if v == nil {
		return 0
	}
	return *v
}
