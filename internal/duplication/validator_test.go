// Copyright 2026 High Five Labs
// SPDX-License-Identifier: Apache-2.0

package duplication

import "testing"

func TestValidation(t *testing.T) {
	for _, tt := range []struct {
		name, identity, stability string
		fields                    []string
		d                         Declaration
		want                      string
		failure                   bool
	}{
		{"new resource", "api/new", "stable", []string{"a"}, Declaration{}, "resource-gap", false},
		{"renamed duplicate", "api/widget", "stable", []string{"a"}, Declaration{}, "duplicate", true},
		{"unmapped", "", "stable", []string{"a"}, Declaration{}, "unmapped", true},
		{"undeclared", "api/widget", "stable", []string{"a", "b"}, Declaration{}, "undeclared", true},
		{"field", "api/widget", "stable", []string{"a", "b"}, Declaration{Classification: "field-gap", Fields: []string{"b"}}, "field-gap", false},
		{"closed", "api/widget", "stable", []string{"a"}, Declaration{Classification: "field-gap", Fields: []string{"a"}}, "retirement-candidate", true},
		{"alpha", "api/widget", "alpha", []string{"a"}, Declaration{Classification: "stability-gap"}, "stability-gap", false},
		{"beta", "api/widget", "beta", []string{"a"}, Declaration{Classification: "stability-gap"}, "retirement-candidate", true},
		{"replacement", "api/widget", "stable", []string{"a", "b"}, Declaration{Classification: "whole-object-replacement", Fields: []string{"b"}}, "invalid", true},
		{"retiring", "api/widget", "stable", []string{"a"}, Declaration{Classification: "retiring", Migration: "Move to upstream"}, "retiring", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			up := Inventory{Version: "v1", Revision: "up", Extractor: "test", Resources: []Resource{{Kind: "Upstream", Identity: "api/widget", Stability: tt.stability, Fields: []string{"a"}}}}
			ext := Inventory{Version: "v1", Revision: "ext", Extractor: "test", Resources: []Resource{{Kind: "Renamed", Identity: tt.identity, Fields: tt.fields}}}
			ds := Declarations{Version: "v1"}
			if tt.d.Classification != "" {
				tt.d.Kind = "Renamed"
				tt.d.Identity = tt.identity
				ds.Gaps = []Declaration{tt.d}
			}
			report, err := Validate(up, ext, ds)
			if err != nil {
				t.Fatal(err)
			}
			if len(report.Findings) != 1 || report.Findings[0].Classification != tt.want || (report.Failures > 0) != tt.failure {
				t.Fatalf("unexpected report: %+v", report)
			}
		})
	}
}
