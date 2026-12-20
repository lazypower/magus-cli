package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lazypower/magus-cli/internal/diff"
	"github.com/lazypower/magus-cli/internal/ir"
	"github.com/lazypower/magus-cli/internal/manifest"
	"github.com/lazypower/magus-cli/internal/systemd"
)

const consumedTarget = "/etc/core/app.conf"

// consumersIR declares consumers of consumedTarget in each form, plus a
// non-consumer, and returns a manifest that owns each declaring body as declared
// except magus-drifted.service, whose installed body differs.
func consumersIR() (*ir.IR, *manifest.Manifest) {
	consumes := "[Unit]\nX-Magus-Consumes=" + consumedTarget + "\n[Service]\nExecStart=/bin/a\n"
	envDropIn := ir.DropIn{Name: "10-env.conf", Contents: "[Service]\nEnvironmentFile=-" + consumedTarget + "\n"}
	in := &ir.IR{
		Units: []ir.Unit{
			{Name: "magus-live.service", Contents: consumes},
			{Name: "magus-env.service", Contents: "[Service]\nExecStart=/bin/b\n", DropIns: []ir.DropIn{envDropIn}},
			{Name: "magus-stopped.service", Contents: consumes},
			{Name: "magus-drifted.service", Contents: consumes},
			{Name: "magus-other.service", Contents: "[Service]\nExecStart=/bin/d\n"},
		},
		Quadlets: []ir.Quadlet{{
			Name: "rl.container", Path: "/var/home/svc/.config/containers/systemd/rl.container",
			Scope: ir.ScopeUser, Owner: "svc",
			Contents: []byte("[Unit]\nX-Magus-Consumes=" + consumedTarget + "\n[Container]\nImage=x\n"),
		}},
	}
	m := manifest.New()
	own := func(path, body string, k diff.Kind) {
		m.PutActive(path, manifest.KindUnit, diff.HashContent([]byte(body), k), manifest.OriginCreate, time.Now())
	}
	for _, u := range in.Units {
		body := u.Contents
		if u.Name == "magus-drifted.service" {
			body = "[Service]\nExecStart=/bin/installed-differently\n"
		}
		own(diff.UnitPath(u.Name), body, diff.KindUnit)
		for _, di := range u.DropIns {
			own(diff.DropInPath(u.Name, di.Name), di.Contents, diff.KindUnit)
		}
	}
	q := in.Quadlets[0]
	own(q.Path, string(q.Contents), diff.KindQuadlet)
	return in, m
}

func restartCounts(sd *systemd.Fake, t *testing.T) map[string]int {
	t.Helper()
	got := map[string]int{}
	for _, c := range sd.Calls() {
		if strings.HasPrefix(c, "Start(") || strings.HasPrefix(c, "EnableNow(") {
			t.Fatalf("refresh started a service: %v", sd.Calls())
		}
		if strings.HasPrefix(c, "Restart(") {
			got[strings.TrimSuffix(strings.TrimPrefix(c, "Restart("), ")")]++
		}
	}
	return got
}

// TestRefreshConsumersAfterRewrite: rewriting a consumed file restarts each
// active, magus-owned system consumer once; leaves a stopped consumer, a
// consumer whose installed body differs, and a non-consumer alone; and names a
// rootless consumer instead of restarting it.
func TestRefreshConsumersAfterRewrite(t *testing.T) {
	in, m := consumersIR()
	sd := systemd.NewFake()
	for _, u := range []string{"magus-live.service", "magus-env.service", "magus-drifted.service", "magus-other.service"} {
		sd.SetActive(u, true)
	}
	var out bytes.Buffer
	if failed := refreshConsumers(sd, &out, in, m, diff.KindFile, consumedTarget); len(failed) != 0 {
		t.Fatalf("failed = %v", failed)
	}
	got := restartCounts(sd, t)
	if len(got) != 2 || got["magus-live.service"] != 1 || got["magus-env.service"] != 1 {
		t.Fatalf("restarts = %v, want magus-live and magus-env once each", got)
	}
	if !strings.Contains(out.String(), "rl.service (user svc) consumes "+consumedTarget) {
		t.Fatalf("rootless consumer not named: %q", out.String())
	}

	// A rewritten unit file is not a consumed file: nothing restarts.
	sd2 := systemd.NewFake()
	refreshConsumers(sd2, &out, in, m, diff.KindUnit, consumedTarget)
	if len(sd2.Calls()) != 0 {
		t.Fatalf("unit rewrite refreshed consumers: %v", sd2.Calls())
	}
}

// TestRefreshConsumersReportsFailedRestart: a consumer whose restart fails is
// returned, and the command's exit turns non-zero.
func TestRefreshConsumersReportsFailedRestart(t *testing.T) {
	in, m := consumersIR()
	sd := systemd.NewFake()
	sd.SetActive("magus-live.service", true)
	sd.FailNext("Restart(magus-live.service)", errors.New("boom"))
	var out bytes.Buffer
	failed := refreshConsumers(sd, &out, in, m, diff.KindFile, consumedTarget)
	if len(failed) != 1 || failed[0] != "magus-live.service" {
		t.Fatalf("failed = %v", failed)
	}
	if consumerRestartExit(failed) != 1 || consumerRestartExit(nil) != 0 {
		t.Fatal("consumerRestartExit does not reflect failures")
	}
}
