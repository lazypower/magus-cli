package ir

import (
	"fmt"
	"path/filepath"
	"strings"
)

// ConsumesKey is the [Unit] key a unit or quadlet uses to declare a managed file
// it reads through a route magus cannot see — a bind mount, a path an
// ExecStartPre renders from, a config the process opens itself. A change to a
// declared file restarts the consumer, the same refresh an EnvironmentFile=
// reference gets (docs/adr-0004-declared-consumption.md).
//
// systemd ignores keys prefixed X- and quadlet copies [Unit] through to the
// generated service unchanged, so the declaration has no effect on the unit
// itself and needs no Butane extension.
const ConsumesKey = "X-Magus-Consumes"

// ConsumedPaths returns the paths a unit/quadlet/drop-in body declares with
// X-Magus-Consumes= in its [Unit] section, in file order. Declarations in any
// other section are not returned; LoadButane refuses them.
func ConsumedPaths(contents string) []string {
	var out []string
	for _, d := range consumesDecls(contents) {
		if d.section == "[Unit]" {
			out = append(out, d.value)
		}
	}
	return out
}

type consumesDecl struct {
	section string
	value   string
}

// consumesDecls scans a unit body for every X-Magus-Consumes= assignment with
// the section it appears in. Blank and comment lines are skipped and spacing
// around = is ignored, matching how systemd reads the file.
func consumesDecls(contents string) []consumesDecl {
	var out []consumesDecl
	section := ""
	for line := range strings.SplitSeq(contents, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(k) == ConsumesKey {
			out = append(out, consumesDecl{section: section, value: strings.TrimSpace(v)})
		}
	}
	return out
}

// validateConsumes refuses an X-Magus-Consumes= declaration that cannot bind.
// Unlike the soft EnvironmentFile= inference, a declaration is the operator's
// explicit statement, so a typo must halt rather than silently never restart:
//
//   - it must sit in [Unit] (quadlet rejects unknown keys in [Container], so the
//     generator would fail and the service would never exist);
//   - its value must be an absolute, clean path (no specifiers: magus binds the
//     literal path it writes);
//   - that path must be a file this same IR declares.
func validateConsumes(in *IR) error {
	declared := make(map[string]bool, len(in.Files))
	for _, f := range in.Files {
		declared[f.Path] = true
	}
	check := func(resource, contents string) error {
		for _, d := range consumesDecls(contents) {
			prefix := fmt.Sprintf("%s: %s=%s", resource, ConsumesKey, d.value)
			switch {
			case d.section != "[Unit]":
				return fmt.Errorf("%s: must be in [Unit], found in %s", prefix, sectionName(d.section))
			case !filepath.IsAbs(d.value) || filepath.Clean(d.value) != d.value:
				return fmt.Errorf("%s: must be an absolute, clean path", prefix)
			case !declared[d.value]:
				return fmt.Errorf("%s: not a file declared under storage.files", prefix)
			}
		}
		return nil
	}
	for _, u := range in.Units {
		if err := check("unit "+u.Name, u.Contents); err != nil {
			return err
		}
		for _, di := range u.DropIns {
			if err := check("unit "+u.Name+" drop-in "+di.Name, di.Contents); err != nil {
				return err
			}
		}
	}
	for _, q := range in.Quadlets {
		if err := check("quadlet "+q.Path, string(q.Contents)); err != nil {
			return err
		}
	}
	return nil
}

func sectionName(s string) string {
	if s == "" {
		return "no section"
	}
	return s
}
