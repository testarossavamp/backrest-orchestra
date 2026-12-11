package main

import (
	"backrest-orchestra/internal/agent"
	"context"
	"encoding/json"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	config := flag.String("config", "/etc/backrest-orchestra/agent.json", "configuration file")
	once := flag.Bool("once", false, "perform a single poll")
	flag.Parse()
	b, e := os.ReadFile(*config)
	if e != nil {
		slog.Error("read config", "error", e)
		os.Exit(1)
	}
	var c agent.Config
	if e = json.Unmarshal(b, &c); e != nil {
		slog.Error("parse config", "error", e)
		os.Exit(1)
	}
	a, e := agent.New(c)
	if e != nil {
		slog.Error("initialize agent", "error", e)
		os.Exit(1)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *once {
		if e = a.Step(ctx); e != nil {
			slog.Error("poll failed", "error", e)
			os.Exit(1)
		}
		return
	}
	a.Run(ctx)
}
