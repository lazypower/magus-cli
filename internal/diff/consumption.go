package diff

import (
	"strings"

	"github.com/lazypower/magus-cli/internal/ir"
)

// Consumption is one file a unit or quadlet consumes, with the key that says so.
type Consumption struct {
	Path string
	Key  string // "EnvironmentFile" or ir.ConsumesKey
}

// ConsumedFiles is the single answer to "which files does this unit body
// consume", and therefore which file changes restart it. Both scopes use it: the
// system apply graph derives notify edges from it, and the user-workload
// reconciler restarts a rootless service from it.
//
// It returns EnvironmentFile= paths (systemd's optional-file "-" prefix
// stripped) and X-Magus-Consumes= declarations from [Unit]. Callers bind an
// entry only when its path is a file the IR declares; for EnvironmentFile= that
// is the soft-edge rule, and X-Magus-Consumes= is already validated at load.
func ConsumedFiles(contents string) []Consumption {
	var out []Consumption
	for _, v := range UnitValues(contents, "EnvironmentFile") {
		out = append(out, Consumption{Path: strings.TrimPrefix(v, "-"), Key: "EnvironmentFile"})
	}
	for _, p := range ir.ConsumedPaths(contents) {
		out = append(out, Consumption{Path: p, Key: ir.ConsumesKey})
	}
	return out
}
