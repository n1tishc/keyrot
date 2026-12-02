package main

import (
	"context"
	"fmt"

	"github.com/n1tishc/keyrot/internal/certrot"
	"github.com/n1tishc/keyrot/internal/inventory"
	"github.com/n1tishc/keyrot/internal/tlsx"
)

func as2Prober(_ *inventory.Inventory, e inventory.Endpoint) (certrot.Prober, error) {
	return nil, fmt.Errorf("%s: AS2 is designed but not implemented yet (see the README roadmap)", e.Name)
}

func as2Check(_ context.Context, _ *inventory.Inventory, e inventory.Endpoint, _ tlsx.Cred) error {
	return fmt.Errorf("%s: AS2 is designed but not implemented yet (see the README roadmap)", e.Name)
}
