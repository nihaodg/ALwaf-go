package main

import (
	"biubo-waf/internal/api"
	"biubo-waf/internal/config"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

var (
	configPath = flag.String("config", "configs/config.yaml", "Path to config file")
	host       = flag.String("host", "", "Override server host")
	port       = flag.Int("port", 0, "Override server port")
	version    = flag.Bool("version", false, "Show version")
)

const versionString = "Biubo WAF v1.0.0-alpha (Go Edition)"

func main() {
	flag.Parse()

	if *version {
		fmt.Println(versionString)
		return
	}

	log.SetFlags(log.LstdFlags | log.Lshortfile)

	log.Println("Starting Biubo WAF Protective Proxy (Go Edition)...")

	if err := config.Load(*configPath); err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	addr := config.Settings.Server.Address()
	if *host != "" {
		addr = fmt.Sprintf("%s:%d", *host, config.Settings.Server.Port)
	} else if *port != 0 {
		addr = fmt.Sprintf("%s:%d", config.Settings.Server.Host, *port)
	}

	log.Printf("Serving on %s", addr)
	log.Printf("Config loaded from %s", *configPath)

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		if err := api.StartServer(addr); err != nil {
			log.Fatalf("Server error: %v", err)
		}
	}()

	log.Println("Biubo WAF is running. Press Ctrl+C to stop.")

	<-quit

	log.Println("Shutting down Biubo WAF...")
	log.Println("Goodbye!")
}
