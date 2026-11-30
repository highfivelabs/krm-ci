// Copyright 2026 High Five Labs
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/highfivelabs/krm-ci/internal/duplication"
	"gopkg.in/yaml.v3"
)

func load(path string, target any, isYAML bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var decode func(any) error
	if isYAML {
		d := yaml.NewDecoder(f)
		d.KnownFields(true)
		decode = d.Decode
	} else {
		d := json.NewDecoder(f)
		d.DisallowUnknownFields()
		decode = d.Decode
	}
	if err := decode(target); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	var extra any
	if err := decode(&extra); err != io.EOF {
		return fmt.Errorf("%s: expected exactly one document", path)
	}
	return nil
}
func run(args []string, out, diagnostics io.Writer) int {
	flags := flag.NewFlagSet("duplication-guard", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	upstream := flags.String("upstream", "", "upstream inventory JSON")
	extension := flags.String("extension", "", "extension inventory JSON")
	gaps := flags.String("gaps", "", "gap declarations YAML")
	mode := flags.String("mode", "enforce", "audit or enforce")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(diagnostics, err); return 2 }
	if (*mode != "audit" && *mode != "enforce") || *upstream == "" || *extension == "" || *gaps == "" || flags.NArg() != 0 {
		return fail(fmt.Errorf("upstream, extension, gaps and valid mode required"))
	}
	var up, ext duplication.Inventory
	var ds duplication.Declarations
	for _, input := range []struct {
		path   string
		target any
		yaml   bool
	}{{*upstream, &up, false}, {*extension, &ext, false}, {*gaps, &ds, true}} {
		if err := load(input.path, input.target, input.yaml); err != nil {
			return fail(err)
		}
	}
	report, err := duplication.Validate(up, ext, ds)
	if err != nil {
		return fail(err)
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return fail(err)
	}
	for _, f := range report.Findings {
		if f.Problem != "" {
			fmt.Fprintf(diagnostics, "%s (%s): %s: %s\n", f.Kind, f.Identity, f.Classification, f.Problem)
		}
	}
	fmt.Fprintf(diagnostics, "%d mappings/declarations; %d findings requiring resolution (%s)\n", len(report.Findings), report.Failures, *mode)
	if report.Failures > 0 && *mode == "enforce" {
		return 1
	}
	return 0
}
func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
