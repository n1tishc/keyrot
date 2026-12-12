// Command keyrot-world plays everyone in the keyrot world who is NOT the EDT team: the gateway's
// admins (who hand the EDT team an API key), the ticket desk, and the trading partners (who own
// private keys, send files on a schedule and answer tickets like people do). keyrot itself never
// imports this code and never reads the partners' directories.
//
//	keyrot-world clock   --scenario FILE --out FILE         start the sim clock now
//	keyrot-world seed    --api URL --state DIR --partners DIR --scenario FILE
//	keyrot-world desk    --listen ADDR --store FILE --clock FILE
//	keyrot-world partner --account NAME --scenario FILE --dir DIR --gateway HOST:PORT
//	                     --known-hosts FILE --desk URL --clock FILE
//	keyrot-world egress  [--keys DIR --known-hosts FILE --log FILE]  our scheduled transfers to vendors + forwarders
//	keyrot-world vendors [--dir DIR --desk URL]                      the vendors' support teams
//	keyrot-world scenario --in PACK [--out FILE] [--run-env]           resolve a scenario pack
//	keyrot-world chaos   [--scenario FILE --clock FILE --log FILE]      play the scenario's chaos list
//	keyrot-world score   [--json] [--account a,b]   the referee's scorecard (exit 2: FAIL)
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/n1tishc/keyrot/internal/desk"
	"github.com/n1tishc/keyrot/internal/simclock"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "clock":
		fs := flag.NewFlagSet("clock", flag.ExitOnError)
		scenario := fs.String("scenario", "world/scenario.yaml", "scenario file (time_scale)")
		out := fs.String("out", "world/.sim/clock.json", "clock file to write")
		start := fs.String("sim-start", "", "sim start time (RFC 3339; default: now)")
		_ = fs.Parse(os.Args[2:])
		err = startClock(*scenario, *out, *start)
	case "seed":
		fs := flag.NewFlagSet("seed", flag.ExitOnError)
		api := fs.String("api", "http://127.0.0.1:8400", "gateway admin API base URL")
		state := fs.String("state", "world/.state", "EDT-side state dir (admin password in, API key out)")
		partners := fs.String("partners", "world/.partners", "partners' side (private keys)")
		scenario := fs.String("scenario", "world/scenario.yaml", "scenario file (partner IPs)")
		clockFile := fs.String("clock", "world/.sim/clock.json", "sim clock file")
		vcfg := vendorSeedConfig{}
		fs.StringVar(&vcfg.vendorsDir, "vendors", "world/.vendors", "vendors' side (their admin passwords and host keys)")
		fs.StringVar(&vcfg.keysDir, "keys", "world/.state/keys", "OUR key store (keyrot's keys_dir)")
		fs.StringVar(&vcfg.knownHosts, "known-hosts", "world/.state/known_hosts", "OUR known_hosts (vendor host keys)")
		fs.StringVar(&vcfg.outLog, "outbound-log", "world/.state/outbound/transfers.jsonl", "our outbound transfer log")
		_ = fs.Parse(os.Args[2:])
		err = seed(*api, *state, *partners, *scenario, *clockFile)
		if err == nil {
			err = seedVendorsFrom(*scenario, *clockFile, vcfg)
		}
	case "desk":
		fs := flag.NewFlagSet("desk", flag.ExitOnError)
		listen := fs.String("listen", ":8500", "listen address")
		store := fs.String("store", "/sim/desk.json", "ticket store")
		clockFile := fs.String("clock", "/sim/clock.json", "sim clock file")
		_ = fs.Parse(os.Args[2:])
		err = runDesk(ctx, *listen, *store, *clockFile)
	case "partner":
		fs := flag.NewFlagSet("partner", flag.ExitOnError)
		account := fs.String("account", "", "partner account")
		scenario := fs.String("scenario", "/scenario.yaml", "scenario file")
		dir := fs.String("dir", "/partner", "the partner's directory (keys, state)")
		gateway := fs.String("gateway", "gateway:2022", "gateway SFTP address")
		kh := fs.String("known-hosts", "/known_hosts", "gateway host keys, as given at onboarding")
		deskURL := fs.String("desk", "http://desk:8500", "ticket desk URL")
		clockFile := fs.String("clock", "/sim/clock.json", "sim clock file")
		tick := fs.Duration("tick", 500*time.Millisecond, "real time between loop iterations")
		_ = fs.Parse(os.Args[2:])
		err = runPartner(ctx, *account, *scenario, *dir, *gateway, *kh, *deskURL, *clockFile, *tick)
	case "egress":
		fs := flag.NewFlagSet("egress", flag.ExitOnError)
		cfg := egressConfig{out: os.Stdout}
		fs.StringVar(&cfg.scenario, "scenario", "/scenario.yaml", "scenario file (vendors)")
		fs.StringVar(&cfg.keysDir, "keys", "/keys", "our key store (read-only)")
		fs.StringVar(&cfg.knownHosts, "known-hosts", "/known_hosts", "the vendors' host keys")
		fs.StringVar(&cfg.logPath, "log", "/log/transfers.jsonl", "our outbound transfer log")
		fs.StringVar(&cfg.clock, "clock", "/sim/clock.json", "sim clock file")
		fs.DurationVar(&cfg.tick, "tick", 500*time.Millisecond, "real time between loop iterations")
		_ = fs.Parse(os.Args[2:])
		err = runEgress(ctx, cfg)
	case "vendors":
		fs := flag.NewFlagSet("vendors", flag.ExitOnError)
		scenario := fs.String("scenario", "/scenario.yaml", "scenario file (vendors)")
		dir := fs.String("dir", "/vendors", "the vendors' side (admin passwords, bot state)")
		deskURL := fs.String("desk", "http://desk:8500", "ticket desk URL")
		clockFile := fs.String("clock", "/sim/clock.json", "sim clock file")
		tick := fs.Duration("tick", 500*time.Millisecond, "real time between loop iterations")
		_ = fs.Parse(os.Args[2:])
		err = runVendors(ctx, *scenario, *dir, *deskURL, *clockFile, *tick, os.Stdout)
	case "scenario":
		fs := flag.NewFlagSet("scenario", flag.ExitOnError)
		in := fs.String("in", "world/scenario.yaml", "scenario or scenario pack (world/scenarios/*.yaml)")
		out := fs.String("out", "", "write it here, resolved (the world's active scenario)")
		runEnv := fs.Bool("run-env", false, "print what a run of it does, as KEY=value lines (for world.sh)")
		_ = fs.Parse(os.Args[2:])
		err = resolveScenario(*in, *out, *runEnv, os.Stdout)
	case "chaos":
		fs := flag.NewFlagSet("chaos", flag.ExitOnError)
		cfg := chaosConfig{out: os.Stdout}
		fs.StringVar(&cfg.scenario, "scenario", "world/.sim/scenario.yaml", "the active scenario (its chaos list)")
		fs.StringVar(&cfg.clock, "clock", "world/.sim/clock.json", "sim clock file")
		fs.StringVar(&cfg.log, "log", "world/.sim/chaos.jsonl", "the chaos log (the referee reads it; keyrot never does)")
		fs.StringVar(&cfg.partnersDir, "partners", "world/.partners", "the partners' directories (host key notices)")
		composeFile := fs.String("compose-file", "world/docker-compose.yml", "the world's compose file")
		_ = fs.Parse(os.Args[2:])
		cfg.composeCmd = []string{"docker", "compose", "-f", *composeFile}
		err = runChaos(ctx, cfg)
	case "score":
		fs := flag.NewFlagSet("score", flag.ExitOnError)
		cfg := refereeConfig{}
		fs.StringVar(&cfg.scenario, "scenario", activeScenario(), "scenario file (partners, IPs, starting keys)")
		fs.StringVar(&cfg.chaosLog, "chaos", "world/.sim/chaos.jsonl", "the chaos log: failures it explains are not keyrot's")
		fs.StringVar(&cfg.partners, "partners", "world/.partners", "the partners' directories")
		fs.StringVar(&cfg.deskStore, "desk-store", "world/.sim/desk.json", "the ticket desk's store")
		fs.StringVar(&cfg.clock, "clock", "world/.sim/clock.json", "sim clock file")
		fs.StringVar(&cfg.api, "api", "http://127.0.0.1:8400", "gateway admin API base URL")
		fs.StringVar(&cfg.stateDir, "state", "world/.state", "dir with the gateway admin password")
		fs.IntVar(&cfg.minRSABits, "min-rsa-bits", 3072, "smallest RSA key a partner may send")
		accounts := fs.String("account", "", "only these partners (comma-separated)")
		fs.StringVar(&cfg.vendorsDir, "vendors", "world/.vendors", "the vendors' side (their admin passwords); \"\" = inbound only")
		fs.StringVar(&cfg.outLog, "outbound-log", "world/.state/outbound/transfers.jsonl", "our MFT's outbound transfer log")
		vendors := fs.String("vendor", "", "only these vendors (comma-separated)")
		asJSON := fs.Bool("json", false, "output JSON")
		_ = fs.Parse(os.Args[2:])
		if *accounts != "" {
			cfg.accounts = strings.Split(*accounts, ",")
		}
		if *vendors != "" {
			cfg.vendors = strings.Split(*vendors, ",")
		}
		var pass bool
		pass, err = runScore(cfg, *asJSON, os.Stdout)
		if err == nil && !pass {
			os.Exit(2)
		}
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "keyrot-world %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: keyrot-world clock|seed|desk|partner|egress|vendors|scenario|chaos|score [flags]  (see -h of each)")
	os.Exit(2)
}

// activeScenario is the scenario the running world was seeded with (world.sh writes it, resolved,
// to .sim/scenario.yaml), or the base scenario.
func activeScenario() string {
	if _, err := os.Stat("world/.sim/scenario.yaml"); err == nil {
		return "world/.sim/scenario.yaml"
	}
	return "world/scenario.yaml"
}

// resolveScenario loads a scenario or pack, writes it resolved, and prints what a run does.
func resolveScenario(in, out string, runEnv bool, w io.Writer) error {
	sc, err := LoadScenario(in)
	if err != nil {
		return err
	}
	if out != "" {
		if err := SaveScenario(sc, out); err != nil {
			return err
		}
		if _, err := LoadScenario(out); err != nil { // what the containers will read
			return fmt.Errorf("the resolved scenario does not load back: %w", err)
		}
	}
	if runEnv {
		days := sc.RunDays
		if days == 0 {
			days = 14
		}
		realSecs := int(days*24*3600/sc.TimeScale + 0.5)
		fmt.Fprintf(w, "SIM_START=%s\nRUN_DAYS=%g\nRUN_REAL=%ds\nINBOUND=%s\nOUTBOUND=%s\nCHAOS=%d\n",
			sc.SimStart, days, realSecs, strings.Join(sc.Campaigns.Inbound, ","), strings.Join(sc.Campaigns.Outbound, ","), len(sc.Chaos))
	}
	return nil
}

func startClock(scenarioPath, out, start string) error {
	sc, err := LoadScenario(scenarioPath)
	if err != nil {
		return err
	}
	simStart := time.Now().UTC().Truncate(time.Minute)
	if start == "" {
		start = sc.SimStart
	}
	if start != "" {
		if simStart, err = time.Parse(time.RFC3339, start); err != nil {
			return fmt.Errorf("--sim-start: %w", err)
		}
	}
	c, err := simclock.New(simStart, sc.TimeScale)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	fmt.Printf("  sim clock: starts %s, x%.0f (1 real minute = %s sim)\n", simStart.Format(time.RFC3339), sc.TimeScale, c.SimDuration(time.Minute))
	return c.Save(out)
}

func runDesk(ctx context.Context, listen, store, clockFile string) error {
	clock, err := simclock.Load(clockFile)
	if err != nil {
		return err
	}
	s, err := desk.NewServer(store, clock.Now)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: listen, Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	fmt.Printf("ticket desk on %s (sim time x%.0f)\n", listen, clock.Scale)
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		return err
	}
	return nil
}

func runPartner(ctx context.Context, account, scenarioPath, dir, gateway, kh, deskURL, clockFile string, tick time.Duration) error {
	sc, err := LoadScenario(scenarioPath)
	if err != nil {
		return err
	}
	p, ok := sc.Persona(account)
	if !ok {
		return fmt.Errorf("no persona for account %q in %s", account, scenarioPath)
	}
	clock, err := simclock.Load(clockFile)
	if err != nil {
		return err
	}
	b, err := newBot(botConfig{persona: p, seed: sc.Seed, dir: dir, gateway: gateway, knownHosts: kh,
		desk: desk.NewClient(deskURL, desk.PartnerUser(account)), clock: clock, out: os.Stdout, tick: tick})
	if err != nil {
		return err
	}
	return b.run(ctx)
}

func runScore(cfg refereeConfig, asJSON bool, w io.Writer) (bool, error) {
	f, err := gather(cfg)
	if err != nil {
		return false, err
	}
	sc := score(f)
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return sc.Pass, enc.Encode(sc)
	}
	printScore(w, sc, f.Scale)
	return sc.Pass, nil
}

func seedVendorsFrom(scenarioPath, clockFile string, cfg vendorSeedConfig) error {
	sc, err := LoadScenario(scenarioPath)
	if err != nil {
		return err
	}
	clock, err := simclock.Load(clockFile)
	if err != nil {
		return err
	}
	return seedVendors(sc, clock, cfg)
}
