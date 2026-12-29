package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/payguard/gateway/internal/arena"
)

func main() {
	all := flag.Bool("all", false, "Run all 74 Attack Arena scenarios (A-G + E2E 1-10)")
	category := flag.String("category", "", "Run a single category (A, B, C, D, E, F, G, E2E)")
	scenario := flag.String("scenario", "", "Run a single scenario ID (e.g. A01, F04, E2E_01)")
	modeStr := flag.String("mode", "protection-on", "Execution mode: protection-on | protection-off-simulated")
	asJSON := flag.Bool("json", false, "Emit full scorecard JSON to stdout")
	list := flag.Bool("list", false, "List all scenarios and exit")
	flag.Parse()

	if *list {
		meta := arena.ListMetadata()
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(meta)
			return
		}
		for _, m := range meta {
			fmt.Printf("%-7s [%-3s] %s\n", m.ID, m.Category, m.Name)
		}
		return
	}

	if !*all && *category == "" && *scenario == "" {
		*all = true
	}

	var mode arena.ExecutionMode
	switch strings.ToLower(strings.TrimSpace(*modeStr)) {
	case "protection-on", "on":
		mode = arena.ModeProtectionOn
	case "protection-off-simulated", "off":
		mode = arena.ModeProtectionOffSimulated
	default:
		fmt.Fprintf(os.Stderr, "invalid --mode %q (expected protection-on or protection-off-simulated)\n", *modeStr)
		os.Exit(2)
	}

	root, err := arena.FindRepoRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	sc, err := arena.Run(root, mode, *category, *scenario)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(sc)
	} else {
		fmt.Printf("PAYGUARD Attack Arena Scorecard (%s)\n", sc.Mode)
		fmt.Printf("Run ID      : %s\n", sc.RunID)
		fmt.Printf("Total       : %d\n", sc.TotalScenarios)
		fmt.Printf("BLOCKED     : %d\n", sc.BlockedCount)
		fmt.Printf("DETECTED    : %d\n", sc.DetectedCount)
		fmt.Printf("FAILED      : %d\n", sc.FailedCount)
		fmt.Printf("INCONCLUSIVE: %d\n", sc.InconclusiveCount)
		fmt.Printf("Duration    : %d ms\n", sc.DurationMs)
		fmt.Printf("Disclaimer  : %s\n\n", sc.Disclaimer)
		for _, r := range sc.Results {
			fmt.Printf("  %-7s [%-12s] %s\n", r.ScenarioID, r.Classification, r.Name)
			if r.FailureDetail != "" {
				fmt.Printf("          detail: %s\n", r.FailureDetail)
			}
		}
	}

	if mode == arena.ModeProtectionOn && (sc.FailedCount > 0 || sc.InconclusiveCount > 0) {
		os.Exit(1)
	}
}
