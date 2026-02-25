package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/azmogoo/vaultscan/internal/ignore"
	"github.com/azmogoo/vaultscan/internal/report"
	"github.com/azmogoo/vaultscan/internal/rules"
	"github.com/azmogoo/vaultscan/internal/scanner"
	"github.com/azmogoo/vaultscan/internal/walker"
)

func run(args []string) error {
	fs := flag.NewFlagSet("vaultscan", flag.ContinueOnError)
	root := fs.String("path", ".", "directory or file to scan")
	format := fs.String("format", "text", "output format: text, json, sarif")
	minSev := fs.String("min-severity", "low", "minimum severity to report")
	ignoreFile := fs.String("ignore-file", ".vaultscanignore", "ignore pattern file")
	maxSize := fs.Int64("max-file-size", 1024*1024, "skip files larger than bytes")
	onlyRules := fs.String("only-rules", "", "comma-separated rule ids")
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}

	abs, err := filepath.Abs(*root)
	if err != nil {
		return err
	}

	ign, err := ignore.Load(filepath.Join(abs, *ignoreFile))
	if err != nil {
		return fmt.Errorf("ignore file: %w", err)
	}

	engine := rules.NewEngine(rules.DefaultRules())
	cfg := scanner.Config{
		Root: abs,
		Walker: walker.Options{
			MaxFileSize: *maxSize,
			Extensions:  walker.DefaultExtensions(),
		},
		Engine:      engine,
		Ignore:      ign,
		MinSeverity: scanner.ParseSeverity(*minSev),
	}
	if *onlyRules != "" {
		cfg.OnlyRules = map[string]struct{}{}
		for _, id := range strings.Split(*onlyRules, ",") {
			id = strings.TrimSpace(id)
			if id != "" {
				cfg.OnlyRules[id] = struct{}{}
			}
		}
	}

	res, err := scanner.Run(cfg)
	if err != nil {
		return err
	}

	var fmtOut report.Format
	switch strings.ToLower(*format) {
	case "json":
		fmtOut = report.JSON
	case "sarif":
		fmtOut = report.SARIF
	default:
		fmtOut = report.Text
	}
	if err := report.Write(os.Stdout, fmtOut, res); err != nil {
		return err
	}
	os.Exit(report.ExitCode(res))
	return nil
}
