//go:build nymv2bundle

package nymv2

import (
	"context"
	"embed"
)

//go:embed circuits/*.lfa2.zst
var files embed.FS

var bundled Loader = func(_ context.Context, c Circuit) ([]byte, error) {
	return files.ReadFile("circuits/" + c.File)
}
