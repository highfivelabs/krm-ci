// Copyright 2026 High Five Labs
// SPDX-License-Identifier: Apache-2.0

package duplication

import (
	"fmt"
	"slices"
	"strings"
)

// Inventory contains adapter-normalized writable cloud attribute paths.
// An empty identity represents an unmapped resource, never a resource gap.
type Inventory struct {
	Version   string     `json:"version"`
	Revision  string     `json:"revision"`
	Extractor string     `json:"extractor"`
	Resources []Resource `json:"resources"`
}
type Resource struct {
	Kind      string   `json:"kind"`
	Identity  string   `json:"resource"`
	Stability string   `json:"stability,omitempty"`
	Fields    []string `json:"fields"`
}
type Declarations struct {
	Version string        `yaml:"version"`
	Gaps    []Declaration `yaml:"gaps"`
}
type Declaration struct {
	Kind           string   `yaml:"kind"`
	Identity       string   `yaml:"resource"`
	Classification string   `yaml:"classification"`
	Fields         []string `yaml:"fields,omitempty"`
	Justification  string   `yaml:"justification,omitempty"`
	Migration      string   `yaml:"migration,omitempty"`
}
type Finding struct {
	Kind           string   `json:"kind"`
	Identity       string   `json:"resource"`
	Upstream       []string `json:"upstream"`
	Classification string   `json:"classification"`
	Missing        []string `json:"missing_fields"`
	Problem        string   `json:"finding,omitempty"`
}
type Report struct {
	Version            string         `json:"version"`
	UpstreamRevision   string         `json:"upstream_revision"`
	ExtensionRevision  string         `json:"extension_revision"`
	UpstreamExtractor  string         `json:"upstream_extractor"`
	ExtensionExtractor string         `json:"extension_extractor"`
	Findings           []Finding      `json:"findings"`
	Counts             map[string]int `json:"counts"`
	Failures           int            `json:"failures"`
}
type key struct{ kind, identity string }

func validateInventory(i Inventory, upstream bool) error {
	if i.Version != "v1" || strings.TrimSpace(i.Revision) == "" || strings.TrimSpace(i.Extractor) == "" || len(i.Resources) == 0 {
		return fmt.Errorf("inventory requires v1, revision, extractor and nonempty resources")
	}
	seen := map[key]bool{}
	for _, r := range i.Resources {
		k := key{r.Kind, r.Identity}
		if strings.TrimSpace(r.Kind) == "" || seen[k] || r.Fields == nil {
			return fmt.Errorf("invalid or repeated inventory entry: %v", k)
		}
		seen[k] = true
		if upstream && (r.Identity == "" || !slices.Contains([]string{"alpha", "beta", "stable"}, r.Stability)) {
			return fmt.Errorf("upstream entry requires canonical identity and known stability: %v", k)
		}
		if r.Identity != strings.TrimSpace(r.Identity) {
			return fmt.Errorf("noncanonical identity: %q", r.Identity)
		}
		for _, f := range r.Fields {
			if f == "" || f != strings.TrimSpace(f) {
				return fmt.Errorf("invalid field path: %q", f)
			}
		}
	}
	return nil
}

func Validate(up, ext Inventory, ds Declarations) (Report, error) {
	report := Report{Version: "v1", UpstreamRevision: up.Revision, ExtensionRevision: ext.Revision, UpstreamExtractor: up.Extractor, ExtensionExtractor: ext.Extractor, Findings: []Finding{}, Counts: map[string]int{}}
	if err := validateInventory(up, true); err != nil {
		return report, fmt.Errorf("upstream: %w", err)
	}
	if err := validateInventory(ext, false); err != nil {
		return report, fmt.Errorf("extension: %w", err)
	}
	if ds.Version != "v1" {
		return report, fmt.Errorf("declarations require version v1")
	}
	decl := map[key]*Declaration{}
	for i := range ds.Gaps {
		d := &ds.Gaps[i]
		k := key{d.Kind, d.Identity}
		if d.Kind == "" || d.Identity == "" || decl[k] != nil {
			return report, fmt.Errorf("invalid or duplicate declaration: %v", k)
		}
		decl[k] = d
	}
	byIdentity := map[string][]Resource{}
	for _, r := range up.Resources {
		byIdentity[r.Identity] = append(byIdentity[r.Identity], r)
	}
	add := func(f Finding) {
		report.Findings = append(report.Findings, f)
		report.Counts[f.Classification]++
		if f.Problem != "" {
			report.Failures++
		}
	}
	for _, r := range ext.Resources {
		f := Finding{Kind: r.Kind, Identity: r.Identity, Upstream: []string{}, Missing: []string{}}
		covered := map[string]bool{}
		matches := byIdentity[r.Identity]
		alphaOnly := len(matches) > 0
		for _, u := range matches {
			f.Upstream = append(f.Upstream, u.Kind)
			alphaOnly = alphaOnly && u.Stability == "alpha"
			for _, field := range u.Fields {
				covered[field] = true
			}
		}
		for _, field := range r.Fields {
			if !covered[field] {
				f.Missing = append(f.Missing, field)
			}
		}
		slices.Sort(f.Upstream)
		f.Upstream = slices.Compact(f.Upstream)
		slices.Sort(f.Missing)
		f.Missing = slices.Compact(f.Missing)
		k := key{r.Kind, r.Identity}
		f.Classification, f.Problem = classify(f, alphaOnly, decl[k])
		delete(decl, k)
		add(f)
	}
	for k := range decl {
		add(Finding{Kind: k.kind, Identity: k.identity, Classification: "invalid", Problem: "stale declaration", Upstream: []string{}, Missing: []string{}})
	}
	slices.SortFunc(report.Findings, func(a, b Finding) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return strings.Compare(a.Identity, b.Identity)
	})
	return report, nil
}

func classify(f Finding, alphaOnly bool, d *Declaration) (string, string) {
	if f.Identity == "" {
		return "unmapped", "canonical resource mapping required"
	}
	overlap := len(f.Upstream) > 0
	if d == nil {
		if !overlap {
			return "resource-gap", ""
		}
		if len(f.Missing) == 0 && !alphaOnly {
			return "duplicate", "upstream already covers mapped fields"
		}
		return "undeclared", "overlap requires a gap declaration"
	}
	switch d.Classification {
	case "resource-gap":
		if !overlap {
			return d.Classification, ""
		}
	case "field-gap", "whole-object-replacement":
		if !overlap {
			return "invalid", "declared overlap has no upstream resource"
		}
		if d.Classification == "whole-object-replacement" && strings.TrimSpace(d.Justification) == "" {
			return "invalid", "ownership justification required"
		}
		if len(d.Fields) == 0 {
			return "invalid", "missing field declarations"
		}
		for _, field := range d.Fields {
			if !slices.Contains(f.Missing, field) {
				return "retirement-candidate", "declared field is no longer a verified gap: " + field
			}
		}
		return d.Classification, ""
	case "stability-gap":
		if alphaOnly {
			return d.Classification, ""
		}
	case "retiring":
		if overlap && strings.TrimSpace(d.Migration) != "" {
			return d.Classification, ""
		}
		return "invalid", "retirement requires upstream support and migration documentation"
	default:
		return "invalid", "unknown classification " + d.Classification
	}
	return "retirement-candidate", "upstream has closed the declared gap; review migration"
}
