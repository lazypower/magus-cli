package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/lazypower/magus-cli/internal/diff"
	"github.com/lazypower/magus-cli/internal/ir"
	"github.com/lazypower/magus-cli/internal/systemd"
)

// TestRefreshConsumersAfterRewrite: rewriting a consumed file restarts each
// active system consumer once, leaves a stopped one and a non-consumer alone,
// and names a rootless consumer instead of restarting it.
func TestRefreshConsumersAfterRewrite(t *testing.T) {
	const target = "/etc/core/app.conf"
	in := &ir.IR{
		Units: []ir.Unit{
			{Name: "magus-live.service", Contents: "[Unit]\nX-Magus-Consumes=" + target + "\n[Service]\nExecStart=/bin/a\n"},
			{Name: "magus-env.service", Contents: "[Service]\nExecStart=/bin/b\n",
				DropIns: []ir.DropIn{{Name: "10-env.conf", Contents: "[Service]\nEnvironmentFile=-" + target + "\n"}}},
			{Name: "magus-stopped.service", Contents: "[Unit]\nX-Magus-Consumes=" + target + "\n[Service]\nExecStart=/bin/c\n"},
			{Name: "magus-other.service", Contents: "[Service]\nExecStart=/bin/d\n"},
		},
		Quadlets: []ir.Quadlet{
			{Name: "rl.container", Scope: ir.ScopeUser, Owner: "svc", Contents: []byte("[Unit]\nX-Magus-Consumes=" + target + "\n[Container]\nImage=x\n")},
		},
	}
	sd := systemd.NewFake()
	for _, u := range []string{"magus-live.service", "magus-env.service", "magus-other.service"} {
		sd.SetActive(u, true)
	}
	var out bytes.Buffer
	refreshConsumers(sd, &out, in, diff.KindFile, target)

	restarted := map[string]int{}
	for _, c := range sd.Calls() {
		if strings.HasPrefix(c, "Restart(") {
			restarted[strings.TrimSuffix(strings.TrimPrefix(c, "Restart("), ")")]++
		}
		if strings.HasPrefix(c, "Start(") {
			t.Fatalf("refresh started a service: %v", sd.Calls())
		}
	}
	want := map[string]int{"magus-live.service": 1, "magus-env.service": 1}
	if len(restarted) != len(want) || restarted["magus-live.service"] != 1 || restarted["magus-env.service"] != 1 {
		t.Fatalf("restarts = %v, want %v", restarted, want)
	}
	if !strings.Contains(out.String(), "rl.service (user svc) consumes "+target) {
		t.Fatalf("rootless consumer not named: %q", out.String())
	}

	// A rewritten unit file is not a consumed file: nothing restarts here.
	sd2 := systemd.NewFake()
	refreshConsumers(sd2, &out, in, diff.KindUnit, target)
	if len(sd2.Calls()) != 0 {
		t.Fatalf("unit rewrite refreshed consumers: %v", sd2.Calls())
	}
}
