package main

import (
	"log"

	"shadow-vault/backend/internal/app"
)

func main() {
	// Load configuration from environment
	cfg := app.NewConfig()

	// Create application with dependency injection
	application, err := app.New(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize application: %v", err)
	}

	// Run with graceful shutdown
	if err := application.Run(); err != nil {
		log.Fatalf("Application error: %v", err)
	}
}
