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

	"yaohuo-oauth-adapter/internal/broker"
	"yaohuo-oauth-adapter/internal/config"
	"yaohuo-oauth-adapter/internal/server"
	adaptertoken "yaohuo-oauth-adapter/internal/token"
	"yaohuo-oauth-adapter/internal/yaohuo"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("load configuration failed", "error", err)
		os.Exit(1)
	}
	logger := newLogger(cfg.LogLevel)
	slog.SetDefault(logger)
	exchanger, err := yaohuo.NewClient(yaohuo.Config{
		TokenURL:       cfg.YaohuoTokenURL,
		ClientID:       cfg.YaohuoClientID,
		ClientSecret:   cfg.YaohuoClientSecret,
		SOCKS5ProxyURL: cfg.SOCKS5ProxyURL,
		ForceTLS12:     cfg.ForceTLS12,
		Timeout:        cfg.UpstreamTimeout,
		MaxAttempts:    cfg.UpstreamMaxAttempts,
		Logger:         logger,
	})
	if err != nil {
		logger.Error("initialize yaohuo client failed", "error", err)
		os.Exit(1)
	}
	sealer, err := adaptertoken.NewSealer(cfg.TokenKeys, cfg.ActiveTokenKey, cfg.TokenIssuer, cfg.TokenAudience, cfg.TokenTTL)
	if err != nil {
		logger.Error("initialize token sealer failed", "error", err)
		os.Exit(1)
	}
	brokerSealer, err := broker.NewSealer(cfg.TokenKeys, cfg.ActiveTokenKey, cfg.BrokerStateTTL, cfg.BrokerCodeTTL)
	if err != nil {
		logger.Error("initialize OAuth broker sealer failed", "error", err)
		os.Exit(1)
	}
	handler, err := server.NewHandler(cfg, exchanger, sealer, brokerSealer, logger)
	if err != nil {
		logger.Error("initialize HTTP handler failed", "error", err)
		os.Exit(1)
	}

	httpServer := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("yaohuo OAuth adapter started", "address", cfg.HTTPAddr, "config", cfg.ConfigFingerprint(), "socks5_proxy_enabled", cfg.SOCKS5ProxyURL != "")
		errCh <- httpServer.ListenAndServe()
	}()

	signalCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			logger.Error("HTTP server stopped unexpectedly", "error", err)
			os.Exit(1)
		}
	case <-signalCtx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
			os.Exit(1)
		}
		logger.Info("yaohuo OAuth adapter stopped")
	}
}

func newLogger(level string) *slog.Logger {
	var slogLevel slog.Level
	switch level {
	case "debug":
		slogLevel = slog.LevelDebug
	case "warn":
		slogLevel = slog.LevelWarn
	case "error":
		slogLevel = slog.LevelError
	default:
		slogLevel = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slogLevel}))
}
