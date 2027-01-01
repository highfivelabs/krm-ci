# Security

Every High Five Labs KRM repository calls krm-ci's workflows, so a weakness here is a weakness in all of them.

Report a vulnerability privately: use **Report a vulnerability** on this
repository's Security tab, or email hello@highfivelabs.dev. Please don't
open a public issue or pull request for it.

What counts: anything that lets a pull request, a comment or a fork write to
a repository it shouldn't, reach a credential, or get past a gate (the `ci`
status, the offload gate, the prose skip). docs/krm-ci.md describes the gates.
