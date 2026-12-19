---
# After the first real edit run `python3 -m homelabnext.registers summaries --restamp <this file>`: it adds a `summary_of:` line below `summary:` (this template is skipped by the lint).
summary: One line, at most 160 characters - which component this threat model covers and its headline gap.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Threat model: COMPONENT

Fill this in about 15 minutes, from the code and the docs, not from memory. One line per
threat. Every control links to a file that exists; a threat with no control is a gap, and a gap
is written down, not hidden. Copy this file to `docs/threat-models/<component>.md` and list it in
[README.md](README.md).

- **Component:** what it is, where its code is, which doc describes it, which ADR decided it.
- **Reviewed:** YYYY-MM-DD, by whom (a person or an agent). Re-review when the component's trust
  boundary, entry points or assets change. This is a record of when, never a deadline.

## Assets

What an attacker would want here: data it holds, authority it exercises, capacity it spends.

- ...

## Trust boundaries and entry points

Who or what may talk to it, over which door, and how each caller is authenticated.

| Entry point | Who reaches it | How the caller is identified |
|---|---|---|
| ... | ... | ... |

## Threats (STRIDE, one line each)

Skip a letter that does not apply and say why in the cell. `Control` links the file (code, unit,
manifest, test) that provides it, or says `none` (and the gap list below names it).

| | Threat | Control |
|---|---|---|
| **S**poofing | who could pretend to be someone else? | ... |
| **T**ampering | what could be changed in transit or at rest? | ... |
| **R**epudiation | what could be done with no record? | ... |
| **I**nformation disclosure | what could leak, and to whom? | ... |
| **D**enial of service | how could it be starved or crowded out? | ... |
| **E**levation of privilege | how could a caller gain more than it was granted? | ... |

## Gaps

What is not covered, or covered by a convention nobody checks. One line each: the gap, how bad
it is (low, medium, high), and the next step (a kanban card, an ADR, or "accepted, because ...").

- ...

## Before a pull request

A new or changed component gets a threat model, and a security-sensitive pull request runs
`/security-review` on its branch and links the result (or says why it was not needed).
