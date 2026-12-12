package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/n1tishc/keyrot/internal/outlog"
	"github.com/n1tishc/keyrot/internal/simclock"
	"github.com/n1tishc/keyrot/internal/sshx"
)

// The egress is OUR side's way out to the vendors, at one fixed IP that every vendor allow-lists:
//
//   - Scheduled transfers: our MFT's outbound transfer sites, standing in for Axway's. Each job
//     loads whatever key <keys>/<vendor>.current points at, at the start of every transfer: the
//     pointer is what keyrot moves at cutover. Every attempt goes to our outbound transfer log.
//   - TCP forwarders, 127.0.0.1:<sftp_port> -> vendor-<name>:2022, so keyrot's verification
//     logins leave from the same IP as production. A probe that trips a vendor's brute-force
//     protection bans our jobs too, as it would in real life.

type egressConfig struct {
	scenario   string
	keysDir    string // keyrot's keys dir (read-only here)
	knownHosts string // the vendors' host keys, as we got them at onboarding
	logPath    string
	clock      string
	tick       time.Duration
	out        io.Writer
}

func runEgress(ctx context.Context, cfg egressConfig) error {
	sc, err := LoadScenario(cfg.scenario)
	if err != nil {
		return err
	}
	clock, err := simclock.Load(cfg.clock)
	if err != nil {
		return err
	}
	logf := func(format string, a ...any) {
		fmt.Fprintf(cfg.out, "[sim %s] egress: %s\n", clock.Now().Format("2006-01-02 Mon 15:04"), fmt.Sprintf(format, a...))
	}
	var wg sync.WaitGroup
	for _, v := range sc.Vendors {
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", v.SFTPPort))
		if err != nil {
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			forward(ctx, ln, vendorAddr(v))
		}()
	}
	logf("forwarding %d vendor(s); scheduled transfers start now", len(sc.Vendors))
	// One schedule per vendor, as an MFT runs them: a vendor that hangs (down for maintenance)
	// must not hold up our transfers to the others.
	var logMu sync.Mutex
	for _, v := range sc.Vendors {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var next time.Time
			for {
				if now := clock.Now(); !now.Before(next) {
					t := egressTransfer(ctx, cfg, v, now)
					logMu.Lock()
					err := outlog.Append(cfg.logPath, t)
					logMu.Unlock()
					if err != nil {
						logf("transfer log: %v", err)
					}
					if t.OK {
						next = now.Add(time.Duration(v.JobEvery))
					} else {
						wait := time.Duration(v.JobRetry)
						if wait <= 0 {
							wait = time.Duration(v.JobEvery)
						}
						next = now.Add(wait)
						logf("%s: transfer FAILED with %s (%s): %s; retry in %s", v.Name, t.KeyFile, t.ErrorKind, t.Error, wait)
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(cfg.tick):
				}
			}
		}()
	}
	wg.Wait()
	return nil
}

func vendorAddr(v Vendor) string { return fmt.Sprintf("vendor-%s:2022", v.Name) }

// forward relays every connection on ln to addr until ctx ends.
func forward(ctx context.Context, ln net.Listener, addr string) {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			up, err := net.DialTimeout("tcp", addr, 10*time.Second)
			if err != nil {
				return
			}
			defer up.Close()
			done := make(chan struct{}, 2)
			go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
			go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
			<-done
		}()
	}
}

// egressTransfer runs one scheduled transfer to a vendor with the key the pointer names now.
func egressTransfer(ctx context.Context, cfg egressConfig, v Vendor, now time.Time) outlog.Transfer {
	t := outlog.Transfer{SimTime: now, RealTime: time.Now().UTC(), Endpoint: v.Name, OK: true}
	fail := func(err error) outlog.Transfer {
		t.OK, t.Error, t.ErrorKind = false, err.Error(), sshx.ErrorKind(err)
		return t
	}
	link := filepath.Join(cfg.keysDir, v.Name+".current")
	// Docker Desktop's file sharing (macOS) keeps serving the OLD target of a symlink that was
	// replaced by rename on the host, until the directory is listed again: a live run kept our
	// jobs on the old key for days after keyrot's cutover. Listing first sees the host's change.
	_, _ = os.ReadDir(cfg.keysDir)
	signer, path, err := sshx.LoadSigner(link)
	if err != nil {
		return fail(err)
	}
	t.KeyFile, t.Fingerprint = filepath.Base(path), ssh.FingerprintSHA256(signer.PublicKey())
	c, err := sshx.Dial(ctx, sshx.DialConfig{Addr: vendorAddr(v), User: v.Account, Signer: signer, KnownHosts: cfg.knownHosts, Timeout: 10 * time.Second})
	if err != nil {
		return fail(err)
	}
	defer c.Close()
	s, err := c.SFTP()
	if err != nil {
		return fail(err)
	}
	name := fmt.Sprintf("%s-%s.dat", strings.ToUpper(v.Name), now.Format("20060102T150405"))
	f, err := s.Create(name)
	if err != nil {
		return fail(err)
	}
	_, err = fmt.Fprintf(f, "ACME %s settlement batch %s\n", v.Display, now.Format(time.RFC3339))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fail(err)
	}
	return t
}
