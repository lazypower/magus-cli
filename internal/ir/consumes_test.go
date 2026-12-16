package ir

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestConsumedPathsUnitSectionOnly(t *testing.T) {
	body := `[Unit]
Description=x
X-Magus-Consumes=/etc/app/a.yml
# X-Magus-Consumes=/etc/app/commented.yml
X-Magus-Consumes = /etc/app/b.yml

[Service]
X-Magus-Consumes=/etc/app/wrong-section.yml
`
	got := ConsumedPaths(body)
	want := []string{"/etc/app/a.yml", "/etc/app/b.yml"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ConsumedPaths = %v, want %v", got, want)
	}
}

func loadDoc(t *testing.T, doc string) (*IR, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "w.bu")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	in, _, err := LoadButane(path, false)
	return in, err
}

// consumesDoc declares /etc/app/settings.yml and a quadlet whose [Unit] or
// [Container] carries the given lines.
func consumesDoc(unitLines, containerLines string) string {
	return `variant: fcos
version: "1.6.0"
storage:
  files:
    - path: /etc/app/settings.yml
      mode: 0644
      contents:
        inline: "k: v\n"
    - path: /etc/containers/systemd/app.container
      mode: 0644
      contents:
        inline: |
          [Unit]
          Description=app
` + unitLines + `
          [Container]
          Image=example.invalid/app:1
` + containerLines
}

func TestLoadButaneAcceptsDeclaredConsumes(t *testing.T) {
	in, err := loadDoc(t, consumesDoc("          X-Magus-Consumes=/etc/app/settings.yml\n", ""))
	if err != nil {
		t.Fatalf("valid declaration refused: %v", err)
	}
	if len(in.Quadlets) != 1 || len(ConsumedPaths(string(in.Quadlets[0].Contents))) != 1 {
		t.Errorf("declaration not carried into the IR: %+v", in.Quadlets)
	}
}

func TestLoadButaneRejectsBadConsumes(t *testing.T) {
	cases := map[string]struct{ unit, container, want string }{
		"undeclared file": {"          X-Magus-Consumes=/etc/app/other.yml\n", "", "not a file declared"},
		"relative path":   {"          X-Magus-Consumes=etc/app/settings.yml\n", "", "absolute, clean path"},
		"unclean path":    {"          X-Magus-Consumes=/etc/app/../app/settings.yml\n", "", "absolute, clean path"},
		"specifier":       {"          X-Magus-Consumes=%h/settings.yml\n", "", "absolute, clean path"},
		"wrong section":   {"", "          X-Magus-Consumes=/etc/app/settings.yml\n", "must be in [Unit]"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadDoc(t, consumesDoc(c.unit, c.container))
			if err == nil {
				t.Fatal("LoadButane accepted an unbindable X-Magus-Consumes=")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q does not contain %q", err, c.want)
			}
		})
	}
}

func TestLoadButaneValidatesConsumesInUnitsAndDropIns(t *testing.T) {
	doc := `variant: fcos
version: "1.6.0"
systemd:
  units:
    - name: web.service
      contents: |
        [Unit]
        X-Magus-Consumes=/etc/web.yml
        [Service]
        ExecStart=/bin/true
`
	if _, err := loadDoc(t, doc); err == nil || !strings.Contains(err.Error(), "unit web.service") {
		t.Errorf("unit body declaration not validated: %v", err)
	}
	doc = `variant: fcos
version: "1.6.0"
systemd:
  units:
    - name: web.service
      dropins:
        - name: 10-magus.conf
          contents: |
            [Unit]
            X-Magus-Consumes=/etc/web.yml
`
	if _, err := loadDoc(t, doc); err == nil || !strings.Contains(err.Error(), "drop-in 10-magus.conf") {
		t.Errorf("drop-in declaration not validated: %v", err)
	}
}
