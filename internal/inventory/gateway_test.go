package inventory

import "testing"

func TestParseGatewayOnlyInventory(t *testing.T) {
	inv, err := Parse([]byte(`
gateways:
  - name: our-gateway
    api_url: http://127.0.0.1:8400
    api_key_file: .state/gateway.apikey
    sftp_host: 127.0.0.1
    sftp_port: 2400
    partners:
      - {account: borealis, partner: Borealis Bank, contact: ops@borealis.example, notice_days: 14}
      - {account: cobalt, partner: Cobalt Health}
`))
	if err != nil {
		t.Fatal(err)
	}
	gw, err := inv.Gateway("our-gateway")
	if err != nil {
		t.Fatal(err)
	}
	if gw.Product != ProductSFTPGo || gw.SFTPAddr() != "127.0.0.1:2400" || len(gw.Partners) != 2 {
		t.Fatalf("gateway %+v", gw)
	}
	if p, ok := gw.Partner("borealis"); !ok || p.NoticeDays != 14 {
		t.Fatalf("partner lookup: %+v %v", p, ok)
	}
	if _, ok := gw.Partner("nobody"); ok {
		t.Fatal("unknown partner found")
	}
	if _, err := inv.Gateway("nope"); err == nil {
		t.Fatal("unknown gateway found")
	}
}

func TestParseRejectsBadGateways(t *testing.T) {
	ok := "api_url: http://h:1, api_key_file: k"
	cases := map[string]string{
		"nothing at all":  "gateways: []\n",
		"no name":         "gateways:\n  - {" + ok + "}\n",
		"bad product":     "gateways:\n  - {name: g, product: axway, " + ok + "}\n",
		"no api url":      "gateways:\n  - {name: g, api_key_file: k}\n",
		"ftp api url":     "gateways:\n  - {name: g, api_url: ftp://h, api_key_file: k}\n",
		"no api key":      "gateways:\n  - {name: g, api_url: http://h:1}\n",
		"dup gateway":     "gateways:\n  - {name: g, " + ok + "}\n  - {name: g, " + ok + "}\n",
		"dup partner":     "gateways:\n  - {name: g, " + ok + ", partners: [{account: a}, {account: a}]}\n",
		"partner no acct": "gateways:\n  - {name: g, " + ok + ", partners: [{partner: X}]}\n",
		"unknown field":   "gateways:\n  - {name: g, " + ok + ", partner: [] }\n",
	}
	for name, y := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(y)); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}
