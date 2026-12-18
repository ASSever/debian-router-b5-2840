package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/database"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/metrics"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

const listenAddress = "127.0.0.1:8081"

func main() {
	if _, err := roles.Runtime(); err != nil {
		log.Fatal(err)
	}
	if len(os.Args) > 1 && os.Args[1] == "desired-import-preview" {
		if err := desiredImportPreview(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	dataDir := os.Getenv("STATE_DIRECTORY")
	if dataDir == "" {
		dataDir = "."
	}
	db, err := database.Open(filepath.Join(dataDir, "router.db"))
	if err != nil {
		log.Fatalf("open state database: %v", err)
	}
	defer db.Close()
	if len(os.Args) > 1 {
		if err := adminCommand(db, os.Args[1:]); err != nil {
			log.Fatalf("administrator command failed: %v", err)
		}
		return
	}
	recovery, finishRecovery := context.WithTimeout(context.Background(), 45*time.Second)
	_, err = recoverRestore(recovery, db, dataDir)
	finishRecovery()
	if err != nil {
		log.Fatal("pending backup restore recovery failed")
	}
	initialized, err := admin.Exists(context.Background(), db)
	if err != nil {
		log.Fatalf("read administrator state: %v", err)
	}
	if !initialized {
		log.Fatal("administrator is not initialized")
	}

	certPath, keyPath, _, err := loadTLSCertificate(dataDir)
	if err != nil {
		log.Fatalf("prepare HTTPS: %v", err)
	}

	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	initCtx, finishInit := context.WithTimeout(stop, 5*time.Second)
	history, err := metrics.Open(initCtx, filepath.Join(dataDir, "metrics.db"))
	finishInit()
	if err != nil {
		log.Printf("open metrics history: %v", err)
	} else {
		collectorDone := make(chan struct{})
		go func() {
			defer close(collectorDone)
			metrics.Collect(stop, history, agentSocketPath(), dataDir)
		}()
		defer func() {
			cancel()
			<-collectorDone
			history.Close()
		}()
	}
	var version string
	if executable, err := os.Executable(); err == nil {
		version = readPackageVersion(executable)
	}
	registry := devices.New(db)
	registryDone := make(chan struct{})
	go func() {
		defer close(registryDone)
		collectDeviceRegistry(stop, registry)
	}()
	defer func() {
		cancel()
		<-registryDone
	}()
	handler := newAPIWithRegistry(db, registry)
	defer handler.owner.probes.stop("")
	refreshDone := make(chan struct{})
	go func() { defer close(refreshDone); handler.owner.scheduleFeeds(stop) }()
	defer func() { cancel(); <-refreshDone }()
	server := newHTTPServer(listenAddress, withDashboard(handler, db, history, version))

	if os.Getenv("ROUTER_LAN_HTTPS") == "yes" {
		if err := serveLAN(stop, dataDir, server.Handler); err != nil {
			log.Printf("LAN HTTPS unavailable: %v", err)
		}
	}
	go func() {
		<-stop.Done()
		shutdownContext, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := server.Shutdown(shutdownContext); err != nil {
			log.Printf("shutdown HTTPS server: %v", err)
		}
	}()

	log.Printf("router-api listening on https://%s", listenAddress)
	if err := server.ListenAndServeTLS(certPath, keyPath); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("router-api failed: %v", err)
	}
}
