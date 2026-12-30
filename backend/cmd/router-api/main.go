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

var errCoordBusy = errors.New("configuration busy or revision changed")

func main() {
	if len(os.Args) > 1 && os.Args[1] == "config-rehearsal" {
		if err := runRehearsal(os.Args[2:], os.Stdout); err != nil {
			if errors.Is(err, errCoordBusy) {
				log.Print(err)
				os.Exit(75)
			}
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "transfer" {
		if err := runTransfer(os.Args[2:], os.Stdin); err != nil {
			if errors.Is(err, errDecisionUnknown) {
				log.Fatal("selection may have changed; verify the approved generation before proceeding")
			}
			log.Fatal("protected transfer unavailable or not authorized")
		}
		return
	}
	if len(os.Args) == 2 && (os.Args[1] == "factory-reset" || os.Args[1] == "factory-reset-console") {
		if err := factoryCommand(os.Args[1] == "factory-reset-console"); err != nil {
			log.Fatal("application reset cancelled or failed; check admin-status and the private backup")
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "snapshot-protect" {
		if len(os.Args) != 4 || os.Args[3] != "--confirm" || protectScheduled(os.Args[2]) != nil {
			log.Fatal("cannot confirm recipient and protect scheduled backup")
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "snapshot-check" {
		if checkEncryptedSnapshot(os.Stdin) != nil {
			log.Fatal("archive verification failed")
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "measurement-lab" {
		if err := serveLab(); err != nil {
			log.Fatal("isolated measurement lab unavailable")
		}
		return
	}
	if _, err := roles.Runtime(); err != nil {
		log.Fatal(err)
	}
	if len(os.Args) > 1 && os.Args[1] == "config-document" {
		if err := portableCommand(os.Args[2:], os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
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
	if len(os.Args) == 2 && os.Args[1] == "collect-metrics" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := metrics.Run(ctx, dataDir, agentSocketPath(), os.Getenv("RUNTIME_DIRECTORY")); err != nil {
			log.Fatalf("metrics collector: %v", err)
		}
		return
	}
	if len(os.Args) == 2 && (os.Args[1] == "snapshot" || os.Args[1] == "snapshot-age") {
		if err := saveLocalSnapshot(dataDir, os.Args[1] == "snapshot-age"); err != nil {
			if errors.Is(err, errBackupNeedsEncryption) {
				log.Fatal("this configuration requires snapshot-age")
			}
			log.Fatal("snapshot unavailable or configuration busy")
		}
		return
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
	// Startup must still allow login and completion of an existing restore.
	release, err := lockState(proxyStateDirectory(), false)
	if err != nil {
		log.Fatal("snapshot in progress")
	}
	_, err = recoverRestore(recovery, db, dataDir)
	release()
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
	runtimeDir := os.Getenv("ROUTER_METRICS_RUNTIME")
	if runtimeDir == "" {
		runtimeDir = "/run/debian-router-metrics"
	}
	history, err := metrics.Reader(filepath.Join(dataDir, "metrics.db"), filepath.Join(runtimeDir, "available"))
	if err != nil {
		log.Printf("open metrics reader: %v", err)
	} else {
		defer history.Close()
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
	handler.owner.deviceHistory = history
	defer handler.owner.probes.stop("")
	archiveDone := make(chan struct{})
	go func() { defer close(archiveDone); handler.owner.scheduleArchives(stop) }()
	defer func() { cancel(); <-archiveDone }()
	refreshDone := make(chan struct{})
	go func() { defer close(refreshDone); handler.owner.scheduleFeeds(stop) }()
	defer func() { cancel(); <-refreshDone }()
	server := newHTTPServer(listenAddress, withDashboard(handler, db, history, version))

	if os.Getenv("ROUTER_LAN_HTTPS") == "yes" {
		handler.owner.lanTLS, err = openLANCertificates(dataDir)
		if err != nil {
			log.Print("LAN HTTPS unavailable")
		} else {
			serveLAN(stop, handler.owner.lanTLS, server.Handler)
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
