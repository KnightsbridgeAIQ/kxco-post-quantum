# Governance

This file says who runs kxco-post-quantum, how decisions are made and how the
project keeps going if someone leaves.

## Who owns the project

Knightsbridge Financial Ltd, trading as KXCO, owns the copyright and publishes
the package. It is registered in England and Wales under company number
15684975. KXCO makes the final decision on the project's scope, its licence and
its releases. The code is licensed under Apache-2.0; see [LICENSE](LICENSE) and
[NOTICE](NOTICE).

## How decisions are made

Every change to `main` arrives as a pull request. Branch protection on `main`
requires:

- two approving reviews from reviewers with write access, neither of them the
  author and at least one a code owner,
- a fresh approval of the latest push, from someone other than whoever pushed it,
- the required CI checks to pass: the test suite on Node 22, 24 and 26 and the
  two NIST ACVP conformance jobs, and
- the same rules for administrators, who cannot bypass them.

Code owners settle day-to-day questions in the pull request or issue where they
arise. The maintainers decide anything the code owners do not agree on.

## Roles

| Role | Who | Responsibilities |
| --- | --- | --- |
| Maintainers | Shayne Heffernan and John Heffernan, as named in the [README](README.md#maintainers) | Set the project's direction and decide disputed questions for KXCO |
| Code owners | The accounts in [.github/CODEOWNERS](.github/CODEOWNERS): `@JohnKHeff`, `@KeralPatel` and `@JackKXCO` | Review and merge pull requests, triage issues and cut releases |
| Administrator | `@JackKXCO` | Repository settings, branch protection and Actions secrets |
| Security contact | The address in [SECURITY.md](SECURITY.md) | Receive vulnerability reports and coordinate fixes and disclosure |
| Contributors | Anyone | Open issues and pull requests, following [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md) |

## Releases

A code owner releases by pushing a `v*` tag on `main`. The
[publish workflow](.github/workflows/publish.yml) then runs the tests and
publishes the package to npm through Trusted Publishing, with provenance
attached. Nobody holds a publishing token for npm. The ML-DSA-87 signatures on a
release are made in CI from a seed stored as a GitHub Actions secret, not on
anyone's machine.

## Continuity

The project carries on if anyone leaves. Three code-owner accounts can
review, merge and close issues, and any of them can cut a release, because
publishing and signing run in CI rather than from a personal account or key. If
the administrator account is lost, the other code owners can still accept
changes and release while KXCO restores administrator access.

## Changing this document

Changes to this file follow the same pull request process as code.
