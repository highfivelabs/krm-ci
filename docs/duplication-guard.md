# Upstream duplication guard (v1)

The provider adapter discovers resources and normalizes writable field paths;
`krm-ci` owns classification and enforcement. The adapter must extract upstream
from the pinned, unmodified source, not the patched build. Coverage references
(e.g. DCL or Terraform) may assist canonical mapping but are not evidence of
upstream reconciliation support.

## Inventory contract

Both inputs are JSON objects, for example:

```json
{"version":"v1","revision":"commit-sha","extractor":"adapter-version","resources":[{"kind":"ExampleResource","resource":"example.api/Resource","stability":"stable","fields":["settings.enabled"]}]}
```

Each inventory must be nonempty. Every entry has a kind, canonical API identity
and explicit field array (possibly empty). Upstream stability is `alpha`, `beta`
or `stable`. An adapter must resolve aliases to the same canonical identity,
regardless of kind name; an empty extension identity reports an unmapped kind.
Use canonical cloud attribute paths, excluding read-only fields. Adapters must
normalize nested fields, collection elements and map values consistently across
both inventories. Multiple upstream kinds for one identity contribute the union
of writable paths; stability is alpha-only if all equivalents are alpha.

Declarations are YAML:

```yaml
version: v1
gaps:
  - kind: ExampleResourceFields
    resource: example.api/Resource
    classification: field-gap
    fields: [additionalField]
```

The HFL-933 policy is preserved: no equivalent means resource gap; overlaps
require declarations. A field gap requires every declared field to be absent
from upstream and present in the extension. Whole-object replacement also
requires a nonempty `justification`; stability gaps require alpha-only support;
retiring requires equivalent upstream and a nonempty `migration`. Closed gaps,
undeclared overlaps, duplicates, unmapped kinds and stale declarations are
findings. Explicit resource-gap declarations become invalid when upstream adds
the resource. This initial policy does not impose additional tracking metadata
on retirement, pending parity review.

## Running

```sh
go run ./cmd/duplication-guard -upstream upstream.json -extension extension.json -gaps gaps.yaml -mode enforce
```

The JSON report on stdout includes revisions, extractor versions, classifications,
missing fields, upstream kinds, counts and findings. Human-readable diagnostics
appear on stderr. Exit 0 means success (or audit findings), 1 means unresolved
findings in enforce mode, and 2 means invalid input or execution failure (when
using the built binary, rather than `go run`).

## Reusable workflow

Callers opt in with `duplication-command`, an adapter command executed from the
extension checkout producing `upstream.json`, `extension.json` and `gaps.yaml`.
Set `duplication-mode: audit` during onboarding, then `enforce` once resolved.
The independent job runs on every invocation, including when test/e2e are
skipped; its result feeds the required `ci` status. The adapter is responsible
for verifying the pin and extraction provenance. The workflow builds the guard
from the same `ci-ref` as the reusable workflow.

Before replacing CCE's guard, compare both implementations using the same pinned
inputs: kind/identity, upstream matches, missing paths, classifications and
failure results. Investigate differences before enabling enforcement.

## Reference parity (HFL-933)

The initial CCE implementation is preserved on `feat/hfl-933-duplication-guard`
(commit `ba54716832fd`). On the CCE upstream pin
`cfc94312852c056b52ee86bc2d30efdf0a8166db`, a temporary exporter of the
reference coverage model produced v1 inventories and declarations. The shared
validator matched all 203 reference CSV rows by kind and identity, upstream
matches, missing field paths, classification and failure status: zero
mismatches. Counts were 62 resource gaps, 1 field gap, 114 undeclared overlaps,
4 duplicates and 22 unmapped entries (140 failures in enforce mode).

This is parity of the classification engine, not proof of mapping completeness:
the reference model excluded unmapped upstream kinds. Production adapters must
resolve those identities rather than silently omit them. CCE migration and
mandatory enforcement remain follow-up work under HFL-933; the reference
validator should be removed from the eventual CCE integration, not maintained
as a second engine.
