// Copyright 2026 High Five Labs
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestExitCodes(t *testing.T) {
	dir := t.TempDir()
	put := func(name, value string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const inventory = `{"version":"v1","revision":"pin","extractor":"test","resources":[{"kind":"Kind","resource":"api/Resource","stability":"stable","fields":["field"]}]}`
	up := put("up.json", inventory)
	ext := put("ext.json", inventory)
	gaps := put("gaps.yaml", "version: v1\ngaps: []\n")
	args := []string{"-upstream", up, "-extension", ext, "-gaps", gaps}
	for _, tt := range []struct {
		mode string
		want int
	}{{"audit", 0}, {"enforce", 1}, {"invalid", 2}} {
		t.Run(tt.mode, func(t *testing.T) {
			var out, diag bytes.Buffer
			if got := run(append(args, "-mode", tt.mode), &out, &diag); got != tt.want {
				t.Fatalf("exit %d, want %d: %s", got, tt.want, diag.String())
			}
			if tt.want != 2 && !bytes.Contains(out.Bytes(), []byte(`"classification": "duplicate"`)) {
				t.Fatalf("missing report: %s", out.String())
			}
		})
	}
	put("gaps.yaml", "version: v1\nunexpected: true\n")
	var out, diag bytes.Buffer
	if got := run(append(args, "-mode", "audit"), &out, &diag); got != 2 {
		t.Fatalf("malformed audit input exit %d", got)
	}
}
