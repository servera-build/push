// Command push is Servera's notification relay: it holds the app's APNs key and forwards sealed
// notifications from installations to the phones paired with them. It never sees what a
// notification says. See README.md and ADR 0077 in servera-build/servera.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

var trustProxy = os.Getenv("PUSH_TRUST_PROXY") == "true"

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("push relay stopped", "err", err)
		os.Exit(1)
	}
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func run(log *slog.Logger) error {
	st, err := openStore(env("PUSH_DB", "push.db"))
	if err != nil {
		return err
	}
	var s sender
	switch {
	case os.Getenv("PUSH_APNS_KEY") != "":
		key, err := loadAPNsKey(os.Getenv("PUSH_APNS_KEY"))
		if err != nil {
			return err
		}
		keyID, teamID := os.Getenv("PUSH_APNS_KEY_ID"), os.Getenv("PUSH_APNS_TEAM_ID")
		if keyID == "" || teamID == "" {
			return errors.New("set PUSH_APNS_KEY_ID and PUSH_APNS_TEAM_ID with PUSH_APNS_KEY")
		}
		s = newAPNs(key, keyID, teamID, map[string]string{
			appIOS: env("PUSH_APNS_TOPIC", "build.servera.app"),
			appMac: env("PUSH_APNS_MAC_TOPIC", "build.servera.mac"),
		})
	case os.Getenv("PUSH_DEV_OUTBOX") != "":
		dir := os.Getenv("PUSH_DEV_OUTBOX")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		log.Warn("no APNs key: notifications are written to a folder", "dir", dir)
		s = &outbox{dir: dir}
	default:
		return errors.New("set PUSH_APNS_KEY (the app's .p8 key), or PUSH_DEV_OUTBOX for development")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		t := time.NewTicker(6 * time.Hour)
		defer t.Stop()
		for {
			if n, err := st.sweep(ctx, 90*24*time.Hour); err != nil {
				log.Warn("sweep failed", "err", err)
			} else if n > 0 {
				log.Info("removed unused grants", "count", n)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()

	srv := &http.Server{
		Addr:              env("PUSH_ADDR", ":8080"),
		Handler:           newRelay(st, s, log).routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	log.Info("push relay listening", "addr", srv.Addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
