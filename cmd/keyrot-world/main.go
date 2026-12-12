// Command keyrot-world plays everyone in the keyrot world who is NOT the EDT team: the gateway's
// admins (who hand the EDT team an API key) and the trading partners (who own private keys and
// log in to the gateway). keyrot itself never imports this code and never reads the partners'
// directory.
//
//	keyrot-world seed --api URL --state DIR --partners DIR --sftp HOST:PORT
//
// seed resets the gateway's partner accounts to a fixed, deliberately imperfect starting state
// (see accounts below), and has each partner log in so the gateway's log has real telemetry.
package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "seed":
		fs := flag.NewFlagSet("seed", flag.ExitOnError)
		api := fs.String("api", "http://127.0.0.1:8400", "gateway admin API base URL")
		state := fs.String("state", "world/.state", "EDT-side state dir (admin password in, API key out)")
		partners := fs.String("partners", "world/.partners", "partner-side dir (private keys, known_hosts)")
		sftpAddr := fs.String("sftp", "127.0.0.1:2400", "gateway SFTP address partners connect to")
		_ = fs.Parse(os.Args[2:])
		if err := seed(*api, *state, *partners, *sftpAddr); err != nil {
			fmt.Fprintln(os.Stderr, "keyrot-world seed:", err)
			os.Exit(1)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: keyrot-world seed [--api URL] [--state DIR] [--partners DIR] [--sftp HOST:PORT]")
	os.Exit(2)
}
