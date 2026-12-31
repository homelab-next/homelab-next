# SPDX-License-Identifier: Apache-2.0
# `make check` is the one command contributors and CI run.  Gates whose tool does not exist
# yet (they arrive with later tasks) are skipped with a visible note, never silently.  Every
# command `check` runs also runs in a required CI job (tools/tests/test_make_matches_ci.py).

PY ?= python3
RUFF ?= $(PY) -m ruff
SCHEMA_CHECK := tools/schema_check.py
ENDPOINT_GATE := tools/no_raw_endpoints.py
ROLE_LINT := tools/role_lint.py
ROLES := $(wildcard ansible/roles/*)
PLAYBOOKS := $(wildcard ansible/playbooks/*.yml)
REGISTERS_OUT := build/registers

.PHONY: help check lint fmt test coverage component-tests hermetic-lint schemas gates decide-lint decide-safety models-check models-report models-eval models-canary agent-lint prompts-lint memory-replay injection-check injection-report injection-eval workflows detections registers ids-check conform conform-check spdx leak-scan secret-scan leak-scan-history changelog-check changelog-cadence changelog-compile constraints docs-site brand clean lab-up lab-down lab-smoke lab-broker

help:
	@echo "targets: check lint fmt test coverage component-tests hermetic-lint schemas gates decide-lint decide-safety models-check models-report models-canary agent-lint prompts-lint memory-replay injection-check injection-report workflows detections registers ids-check conform conform-check spdx leak-scan secret-scan leak-scan-history changelog-check licence-check docs-site clean"
	@echo "experimental and frozen components (tools/experimental.yml; never in check): experimental"
	@echo "Code Mode golden suites (CM-6; checked in gates): codemode-golden-report"
	@echo "hygiene: helpers-lint dup-check tls-lint (and the F-23 edge lint) workstation-lint run-output-lint keyring-check keyring"
	@echo "knowledge graph (local docs/graph/, integrity checked in gates): graph"
	@echo "strategy to task (examples/strategy, docs/strategy.md; frozen, run by experimental): strategy"
	@echo "script catalog (M-01, M-02, M-04): scripts-check"
	@echo "invariants register, fast criteria, never pages (not in check; CI runs it): invariants"
	@echo "lab-in-a-box (needs docker with compose): lab-up lab-down lab-smoke lab-broker"
	@echo "live (needs a real model endpoint): injection-eval MODEL=<role> REGISTRY=<file> ROLES=<file>; models-eval REGISTRY=<file>; models-canary REGISTRY=<file> ROLE=<role>"
	@echo "Go (needs a Go toolchain; CI's go job runs it): controller-check orchestration-conformance"
	@echo "provider (needs a network for the pinned fetch, and Python 3.14): agent-runtime-hermes-conformance"
	@echo "override RUFF=/path/to/ruff if ruff is not importable as a module"

check: lint component-tests hermetic-lint test schemas gates decide-lint decide-safety models-check agent-lint prompts-lint injection-check workflows scripts-check detections registers ids-check conform-check spdx leak-scan changelog-check docs-site
	@echo "make check: OK"

lint:
	$(RUFF) check .
	$(RUFF) format --check .

fmt:
	$(RUFF) check --fix .
	$(RUFF) format .

# The same selection as CI's test job (tools/tests/test_make_matches_ci.py holds them equal).  The
# tests of the components in tools/experimental.yml are deselected here and run by `experimental`.
# test_this_repo_meets_the_floor runs tools/coverage_floor.py, the whole suite again under
# coverage, which no suite time budget allows for; `coverage` below runs it on its own, as CI's
# coverage job does.
# The `static` tests (repository-consistency rules: they read the tree, run no product) run in
# `precheck` (static-tests below), and the `perf` tests (wall-clock bounds, flaky on a loaded
# runner) run in the nightly workflow only, so neither is part of this selection.
PYTEST_ARGS := -q -m "not live and not experimental and not static and not perf" --deselect tools/tests/test_coverage_floor.py::test_this_repo_meets_the_floor
test:
	$(PY) -m pytest $(PYTEST_ARGS)

# LL-615 (2026-11-30): run the role suite AGAIN with every mapping input alphabetized to the form
# inventory rendering shows the role on a real apply.  A test that passes under `make test` but
# fails here is hiding a key-order dependency in the role it exercises (the thermal_guard node-a
# first apply, PR #771; see tests/roles/conftest.py --hnx-sort-role-inputs and SORT_MAPPINGS in
# rolerun.py).  `make test-role-keyorder` runs it; CI's test-role-keyorder job does too, as 40 shards
# (SHARD=I/N passes --shard I/N; unset runs the whole suite).
.PHONY: test-role-keyorder
test-role-keyorder:
	$(PY) -m pytest -q -p no:cacheprovider -n auto --dist loadfile -m "not live and not experimental and not static and not perf" --hnx-sort-role-inputs $(if $(SHARD),--no-loadscope-reorder --shard $(SHARD)) tests/roles

# The pytest rules that only read the repository (marker `static`, written on the test: the files
# that carry it are the selection), in one run on every CPU: the precheck's share of the suite.
.PHONY: static-tests
check: static-tests
static-tests:
	$(PY) -m pytest -q -p no:cacheprovider -n auto -m "static and not live and not experimental" $$(git grep -l -e "mark\.static" -- "tests/*.py" "tools/tests/*.py" "conformance/*.py")

# `make precheck`: every static gate of `check` (all but the suite and the coverage floor), the
# hygiene checks, the invariants' fast criteria, the ratchets against BASE and the static tests, in
# one parallel make run (tools/precheck.sh picks BASE and the job count, and prints what failed).
# CI's first job runs it; run it before every push (tools/install-prepush-hook.sh installs a hook).
.PHONY: precheck precheck-run ratchets hygiene
precheck:
	PY="$(PY)" tools/precheck.sh
precheck-run: lint component-tests hermetic-lint schemas gates decide-lint decide-safety models-check
precheck-run: agent-lint prompts-lint injection-check workflows scripts-check detections registers
precheck-run: ids-check conform-check spdx leak-scan changelog-check docs-site gateway-check bindings-check
precheck-run: mcp-check contracts private-overlay-check licence-check helpers-lint dup-check tls-lint
precheck-run: caddy-lint workstation-lint keyring-check run-output-lint invariants hygiene ratchets
precheck-run: static-tests go-lint actions-lint module-tests

# The module tests the change since BASE can affect (tools/precheck_modules.py, CI's selection
# rules); in CI itself the test shards run them.
.PHONY: module-tests
module-tests:
	$(PY) tools/precheck_modules.py --base "$(BASE)"

# gofmt, vet and the pinned staticcheck of CI's `go` job, before the push: only when the change touches a
# Go module, and not in CI, where that job runs them.  Without a Go toolchain it says so and passes.
.PHONY: go-lint
go-lint:
	@if [ -n "$$CI" ]; then echo "go-lint: left to CI's go job"; \
	elif [ -z "$(BASE)" ] || git diff --quiet $(BASE) -- orchestrator; then echo "go-lint: no change under orchestrator/"; \
	elif ! command -v go >/dev/null; then echo "go-lint: SKIPPED, no go here: CI's go job runs gofmt, vet and staticcheck"; \
	else cd orchestrator && bad=$$(gofmt -l .) && if [ -n "$$bad" ]; then echo "not gofmt-formatted: $$bad"; exit 1; fi \
	  && go vet ./... && go tool -modfile=tools/go.mod staticcheck ./... && echo "go-lint: ok"; fi

# actionlint (with shellcheck over the run: blocks) as CI's `external-tools` job calls it.  ~/.local/bin
# is looked in too: a push hook over ssh does not always have it.  Without the tools it says so and
# passes; CI then is the first to check the workflows.
.PHONY: actions-lint
actions-lint:
	@PATH="$$PATH:$$HOME/.local/bin"; if [ -n "$$CI" ]; then echo "actions-lint: left to CI's external-tools job"; \
	elif ! command -v actionlint >/dev/null || ! command -v shellcheck >/dev/null; then \
	  echo "actions-lint: SKIPPED, actionlint or shellcheck is not installed: the workflows were NOT checked here"; \
	else actionlint -no-color && echo "actions-lint: ok"; fi

# once per clone or worktree: `make precheck` as the git pre-push hook (git push --no-verify skips it)
.PHONY: prepush-hook
prepush-hook:
	tools/install-prepush-hook.sh

# merge markers, files over 512 KB, private keys, YAML/JSON syntax and symlinks over every tracked
# file (the pre-commit hooks that need no environment of their own)
check: hygiene
hygiene:
	$(PY) tools/hygiene.py

# The ratchets that hold a change to its base (BASE=<rev>; tools/precheck.sh sets it from CI's
# event or the merge base with origin/main): the product-name and copy-paste baselines and the
# allowlist counts never grow, the leak scan reads every line BASE..HEAD added (LL-686),
# tools/experimental.yml only shrinks (HNX_EXPERIMENTAL_GROWTH), each changed module path's review
# tier and code owner, a role-table change's swap record, and the decision questions' wording
# record only grows.  A file the change deleted must not come back through a merge of main (LL-825).
# With no BASE every line is empty and the target does nothing.
ratchets:
	$(if $(BASE),$(PY) tools/product_name_lint.py --base $(BASE) .)
	$(if $(BASE),$(PY) tools/allowlist_ratchet.py --base $(BASE) .)
	$(if $(BASE),$(PY) tools/dup_check.py --base $(BASE) .)
	$(if $(BASE),$(PY) tools/brought_back.py --base $(BASE))
	$(if $(BASE),$(PY) tools/leak_scan.py --history $(BASE)..HEAD)
	$(if $(BASE),$(PY) tools/experimental.py ratchet --base $(BASE) .)
	$(if $(BASE),$(PY) -m homelabnext.cli modules review-tier --base $(BASE))
	$(if $(BASE),$(PY) -m homelabnext.cli modules swap-gate --base $(BASE))
	$(if $(BASE),$(PY) -m homelabnext.cli decide questions check --dir homelabnext/decide/questions --base $(BASE))

# Q-07: each security-critical unit (broker, scope guard, records lifecycle, decide cascade, the
# agent grant ceiling and the others listed in tools/coverage_floor.py) keeps >= 80% line
# coverage from its own tests.  A prerequisite of `check`, as the coverage job is of CI.
check: coverage
coverage:
	$(PY) tools/coverage_floor.py

# every package, conformance capability, role, plugin, compose stack and tool has tests
component-tests:
	$(PY) tools/component_tests.py

# test code reads neither the wall clock nor unseeded randomness (the network is guarded at run
# time by tests/network_guard.py)
hermetic-lint:
	$(PY) tools/hermetic_lint.py

# the generated module-manifest schemas, examples and negatives match their generators
# BASE=<rev> also checks that schemas/_frozen/ is append-only against it (CI: the PR base)
schemas:
	$(PY) $(SCHEMA_CHECK) --strict $(if $(BASE),--base $(BASE))
	$(PY) -m homelabnext.schemas --check
	$(PY) tools/in_house_check.py $(if $(BASE),--base $(BASE))
	$(PY) tools/fuzz_coverage.py

# endpoints come from the registry; role and playbook rules come from the role interface;
# `custom check` fails on an unowned or expired customization; the system and capability pages
# (docs/systems/, docs/capabilities/) match the registry and the conformance code; the generated
# facts in the docs (`hnx docs facts`: capability names, tool classes, schema versions) are current; the status
# source catalog (docs/status/sources.md) and views.yml match the registry; the knowledge graph
# has no dangling edge or duplicate id; docs/terms.md matches homelabnext/agent/terms.md; the
# module loader loads the example lab (modules-check); the example log pipeline's runtime table
# (examples/log-pipeline/, docs/log-pipeline.md) matches the example guests
CODEMODE_GOLDEN := homelabnext/golden/examples/codemode/report.json
gates:
	$(PY) $(ENDPOINT_GATE) .
	$(PY) tools/product_name_lint.py .
	$(PY) tools/product_name_lint.py --identifiers .
	$(PY) tools/yaml_loader_lint.py .
	$(PY) tools/table_name_lint.py .
	$(PY) tools/prompt_egress_vectors.py --check
	$(PY) tools/allowlist_ratchet.py .
	$(PY) tools/contract_check.py $(if $(BASE),--base $(BASE))
	$(PY) $(ROLE_LINT) $(ROLES)
	$(PY) $(ROLE_LINT) --playbook $(PLAYBOOKS) --inventory ansible/inventory/example/hosts.yml
	$(PY) -m homelabnext.cli custom check
	$(PY) -m homelabnext.cli docs systems check examples/services.yml docs/systems
	$(PY) -m homelabnext.cli docs capabilities check
	$(PY) -m homelabnext.cli docs index check docs/README.md docs/adr/README.md
	$(PY) -m homelabnext.cli docs facts check
	$(PY) -m homelabnext.cli codemode gen --check
	$(PY) -m homelabnext.cli golden codemode --check $(CODEMODE_GOLDEN)
	$(PY) -m homelabnext.cli evals check
	$(PY) -m homelabnext.cli status catalog check
	$(PY) -m homelabnext.cli status views check
	$(PY) -m homelabnext.cli graph check
	$(PY) -m homelabnext.cli agent terms --check docs/terms.md
	$(PY) -m homelabnext.cli guests plan examples/minimal/guests --site examples/minimal/site.yml \
	  --target runtime-labels --against examples/log-pipeline --exit-code
	$(MAKE) modules-check

# the module loader (ADR-0027 follow-up 9) over the example lab: every manifest, every profile's
# site rules and supply chain, and what runs on small-lab against what it declares
.PHONY: modules-check
modules-check:
	for site in examples/modules/sites/*.yml; do \
	  $(PY) -m homelabnext.cli modules check --examples --site "$$site" || exit 1; \
	done
	$(PY) -m homelabnext.cli modules check --examples --site examples/modules/sites/small-lab.yml \
	  --running schemas/platform/examples/module_inventory.small-lab.yml

# each module path the working tree changes against BASE (default origin/main): its review tier,
# and a valid CODEOWNERS owner (as of BASE) for every human-approve one (ADR-0027 follow-up 4);
# not part of gates, which has no base to compare with (CI runs it in the ratchets target of
# `make precheck`, against the event's base)
.PHONY: modules-review-tier
# BASE itself stays empty unless given (make variables are global, and schemas and ids-check treat
# a set BASE as an opt-in comparison), so the targets that need a base default it here instead
REVIEW_BASE = $(or $(BASE),origin/main)
modules-review-tier:
	$(PY) -m homelabnext.cli modules review-tier --base "$(REVIEW_BASE)"

# a swap record 1.2 against BASE (default origin/main) and the working tree: the record, the
# manifests and the site it starts from, with the model evidence read from the repository (the
# role table after from the working tree; the table before, the model store, the evaluation
# reports and the golden suites from BASE). Not part of gates: the tree holds no swap record of
# its own to check (the schema examples are fictional)
.PHONY: swap-check
swap-check:
	@test -n "$(RECORD)" -a -n "$(SITE)" || { echo "usage: make swap-check RECORD=<swap record> SITE=<site> [BASE=<rev>]"; exit 2; }
	$(PY) -m homelabnext.cli modules swap-check "$(RECORD)" --site "$(SITE)" --base "$(REVIEW_BASE)" --examples

# the role table against BASE (default origin/main): a change must be covered by a swap record
# under examples/swaps/ whose legs hold against BASE's evidence. Not part of gates, which has no
# base to compare with (CI runs it in the ratchets target of `make precheck`)
.PHONY: swap-gate
swap-gate:
	$(PY) -m homelabnext.cli modules swap-gate --base "$(REVIEW_BASE)"

# The experimental and frozen components (tools/experimental.yml, the one list): their gates and
# their tests (`-m "experimental and not live"`), outside `check`, which none of them blocks.  CI
# runs the same as its `experimental` job, allowed to fail and needed by no other job
.PHONY: experimental
experimental:
	$(PY) tools/experimental.py run

# after changing a Code Mode golden suite or script, the tool-result template, the corpus or the
# harness: regenerate the report and commit it
.PHONY: codemode-golden-report
codemode-golden-report:
	$(PY) -m homelabnext.cli golden codemode --out $(CODEMODE_GOLDEN)

# every decision spec git tracks is complete, asks well-formed questions, and inline specs stay fast
decide-lint:
	$(PY) -m homelabnext.cli decide lint

# K-15: the required safety specs (sensitive-content, hostile-content, purpose-consistency,
# disclosure-risk) exist, are safety-only and pass their case sets against deterministic fakes
decide-safety:
	$(PY) -m homelabnext.cli decide safety

# G-11: every model binding is pinned by version and digest, and the committed evaluation report
# (golden suites + the K-12 replay gate, against the deterministic fake) is the one for these pins
MODEL_ROLES := examples/model_roles.json
MODEL_EVAL := examples/model_roles.eval.json
# the model store and serving plan (docs/model-serving.md): the example store is valid, every
# binding resolves to an entry its engine may serve, and the generated vllm_server instances and
# gateway config match the plan
SERVING := examples/model-serving
# the committed MODEL_EVAL is the fake's; an overlay with real models checks its live report with
# `make models-check MODEL_EVAL=<live report> MODELS_CHECK_FLAGS=--require-live` (a canary entry
# that ran against the fake then fails; docs/compute-model.md, "The egress canary")
MODELS_CHECK_FLAGS ?=
models-check:
	$(PY) -m homelabnext.cli golden pins check --roles $(MODEL_ROLES) --report $(MODEL_EVAL) $(MODELS_CHECK_FLAGS)
	$(PY) -m homelabnext.cli models store validate $(SERVING)/model_store.json --roles $(SERVING)/model_roles.json
	$(PY) -m homelabnext.cli models serving check $(SERVING)/serving.yml $(SERVING)
	$(PY) -m homelabnext.cli gen gateway render $(SERVING)/gateway.yml $(SERVING)/gateway --check

# the LLM gateway config is generated from the role table and the agent
# profiles: no drift, and no local-only or agent role can reach a cloud model (docs/llm-gateway.md)
GATEWAY_SPEC := compose/lab-in-a-box/config/llm-gateway/gateway.yml
# the conformance gateway spec (ADR-0038 decision 7): rendered only with the test-only option
CONFORMANCE_GATEWAY := compose/lab-in-a-box/config/llm-gateway-conformance
# the gateway in front of the orchestration controller's engines: --check also holds the
# controller's backend list and its HERMES_HOMEs to the spec (docs/orchestration-controller.md)
ORCH_GATEWAY := examples/llm-orchestrator-gateway
.PHONY: gateway-check gateway-render
check: gateway-check
gateway-check:
	$(PY) -m homelabnext.cli gen gateway render $(GATEWAY_SPEC) $(dir $(GATEWAY_SPEC)) --check
	$(PY) -m homelabnext.cli gen gateway render $(CONFORMANCE_GATEWAY)/gateway.yml $(CONFORMANCE_GATEWAY) --conformance --check
	$(PY) -m homelabnext.cli gen gateway render $(ORCH_GATEWAY)/gateway.yml $(ORCH_GATEWAY)/gateway --check

# consumers bind only to a primary (ADR-0039 decision 3): the example registry's upstreams, the
# role table, the evaluation report's canary bindings, every workflow pack, the example gateway
# specs and each reference site's requires through its selection (docs/interfaces.md, "Registry
# and naming")
BINDINGS_GATEWAYS := $(GATEWAY_SPEC) $(CONFORMANCE_GATEWAY)/gateway.yml $(ORCH_GATEWAY)/gateway.yml
.PHONY: bindings-check
check: bindings-check
bindings-check:
	for site in examples/modules/sites/*.yml; do \
	  $(PY) -m homelabnext.cli registry bindings examples/services.yml --reference-examples \
	    --roles $(MODEL_ROLES) \
	    --eval-report $(MODEL_EVAL) --packs workflows/packs \
	    $(foreach g,$(BINDINGS_GATEWAYS),--gateway $(g)) \
	    --site "$$site" --modules examples/modules || exit 1; \
	done

# the Go loader's judgement of the controller's fictional example configuration (ADR-0026 decision
# 17): its profiles, their grants against the catalog, the registers, the runner and the pool,
# with no database, port, network or secret read. CI's go job runs it; it needs a Go toolchain.
# the orchestration suite, strict, against the controller built from this checkout, with process
# fault injection (tools/orchestration_conformance.py; ADR-0026 PR 2.8). Needs Go; loopback only.
.PHONY: orchestration-conformance
orchestration-conformance:
	cd orchestrator && GOFLAGS=-mod=readonly GOWORK=off go build -o ../build/controller ./cmd/controller
	rm -rf build/orchestration-conformance
	$(PY) tools/orchestration_conformance.py run --controller build/controller --work $(CURDIR)/build/orchestration-conformance --strict

# the same suite, strict, on the controller's other runner configurations (ADR-0051 decision 18):
# the exec runner alone, then both runners in one controller with the runner chosen per profile
# (the suite's profiles on the agent runner, then on the exec runner; each mixed run ends with the
# mixed probe: an exec profile and an agent profile queued together, each run by its own runner,
# never at the same time). CI's orchestration-conformance job runs the same three.
.PHONY: orchestration-conformance-kinds
orchestration-conformance-kinds:
	cd orchestrator && GOFLAGS=-mod=readonly GOWORK=off go build -o ../build/controller ./cmd/controller
	rm -rf build/orchestration-conformance-exec build/orchestration-conformance-profile-agent build/orchestration-conformance-profile-exec
	$(PY) tools/orchestration_conformance.py run --controller build/controller --work $(CURDIR)/build/orchestration-conformance-exec --strict --runner exec
	$(PY) tools/orchestration_conformance.py run --controller build/controller --work $(CURDIR)/build/orchestration-conformance-profile-agent --strict --runner profile --profile-default agent
	$(PY) tools/orchestration_conformance.py run --controller build/controller --work $(CURDIR)/build/orchestration-conformance-profile-exec --strict --runner profile --profile-default exec

# the agent-runner suite against the Hermes Agent provider (modules/agent-runtime-hermes; ADR-0051
# decision 11): the runtime fetched by commit and hash and its wheels by hash (the only step with
# a network), the patched tree built and held to the manifest's digests, then the suite against
# the provider (every check a pass) and upstream as shipped (the module's checks fail). Needs
# the Python that runtime/pin.yml names.
.PHONY: agent-runtime-hermes-conformance
agent-runtime-hermes-conformance:
	$(PY) tools/agent_runtime_hermes.py fetch --work $(CURDIR)/build/agent-runtime-hermes
	$(PY) tools/agent_runtime_hermes.py build --work $(CURDIR)/build/agent-runtime-hermes
	$(PY) tools/agent_runtime_hermes.py run --work $(CURDIR)/build/agent-runtime-hermes

# what the provider's role installs on a guest (modules/agent-runtime-hermes/README.md, "Installing
# on a guest"): one tar of the pinned interpreter, the runtime's source and its wheels, each by
# hash, and its sha256. Needs a network and linux on the pin's machine type.
.PHONY: agent-runtime-hermes-bundle
agent-runtime-hermes-bundle:
	$(PY) tools/agent_runtime_hermes.py bundle --work $(CURDIR)/build/agent-runtime-hermes --out $(CURDIR)/build/agent-runtime-hermes-bundle/agent-runtime-hermes.tar

# the role's proof, as CI's agent-runtime-hermes-install job runs it: converge twice in a Debian 13
# container without a network, then hold the installed tree's digest to the manifest. Needs docker.
.PHONY: agent-runtime-hermes-install
agent-runtime-hermes-install: export HNX_PY = $(PY)
agent-runtime-hermes-install: export BUNDLE = $(CURDIR)/build/agent-runtime-hermes-bundle/agent-runtime-hermes.tar
agent-runtime-hermes-install: export PREFIX = $(CURDIR)/build/agent-runtime-hermes-guest/hnx-agent-runtime
agent-runtime-hermes-install: agent-runtime-hermes-bundle
	tools/agent_runtime_hermes_install.sh up
	tools/agent_runtime_hermes_install.sh converge; rc=$$?; \
	  [ $$rc -ne 0 ] || tools/agent_runtime_hermes_install.sh digest; rc=$$?; \
	  tools/agent_runtime_hermes_install.sh down; exit $$rc

# the pinned artefact the orchestration module deploys (modules/orchestration): the controller as a
# static, reproducible binary (no VCS stamp, no build id, trimmed paths) and its sha256, which the
# site pins as orchestration_binary_sha256. The same source and Go toolchain give the same bytes.
.PHONY: orchestration-binary
orchestration-binary:
	cd orchestrator && CGO_ENABLED=0 GOFLAGS=-mod=readonly GOWORK=off go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o ../build/hnx-controller ./cmd/controller
	sha256sum build/hnx-controller

.PHONY: controller-check
controller-check:
	cd orchestrator && GOFLAGS=-mod=readonly GOWORK=off go run ./cmd/controller check --config deploy/examples/controller.yaml

# the MCP catalog (docs/mcp-catalog.md, ADR-0024): every record valid and reviewed, the registry's
# MCP entries and every profile's grants resolve to it, and the rendered example client configs
# (every home of every render spec) have no drift
MCP_SPECS := $(wildcard examples/mcp/clients/*.yml)
.PHONY: mcp-check mcp-render
check: mcp-check
mcp-check:
	$(PY) -m homelabnext.cli mcp catalog check
	@for s in $(MCP_SPECS); do $(PY) -m homelabnext.cli mcp catalog render --spec $$s --check || exit 1; done

# after changing a catalog record, a render spec or a profile: regenerate and commit
mcp-render:
	@for s in $(MCP_SPECS); do $(PY) -m homelabnext.cli mcp catalog render --spec $$s || exit 1; done

# after changing the role table, a profile or the gateway spec: regenerate and commit
gateway-render:
	$(PY) -m homelabnext.cli gen gateway render $(GATEWAY_SPEC) $(dir $(GATEWAY_SPEC))
	$(PY) -m homelabnext.cli gen gateway render $(CONFORMANCE_GATEWAY)/gateway.yml $(CONFORMANCE_GATEWAY) --conformance
	$(PY) -m homelabnext.cli gen gateway render $(ORCH_GATEWAY)/gateway.yml $(ORCH_GATEWAY)/gateway

# after changing the example store, its role table or its serving spec: regenerate and commit
.PHONY: serving-render
serving-render:
	$(PY) -m homelabnext.cli models serving render $(SERVING)/serving.yml $(SERVING)
	$(PY) -m homelabnext.cli gen gateway render $(SERVING)/gateway.yml $(SERVING)/gateway

# after changing a pin, a golden suite or the replay inputs: regenerate the report and commit it
models-report:
	$(PY) -m homelabnext.cli golden pins report --roles $(MODEL_ROLES) --report $(MODEL_EVAL)

# LIVE, never in CI: the same evaluation against the real pinned models through the resolver.
# To vet a model for a swap, commit build/models/eval.json as examples/model-evals/<name>.json in
# its own change, before the change that rebinds it (docs/modules.md, "Swap record 1.2").
models-eval:
	@test -n "$(REGISTRY)" || { echo "usage: make models-eval REGISTRY=<services.yml> [MODEL_ROLES=<roles.json>]"; exit 2; }
	$(PY) -m homelabnext.cli golden pins report --roles $(MODEL_ROLES) --registry $(REGISTRY) --report build/models/eval.json

# ADR-0047 decision 9: after changing an agent, its prompt, suite or a pin, regenerate the fake
# report `gates` checks (`hnx evals run`).  This target is LIVE, never in CI: the harness mode
# against the real models through the gateway; the runner mode is not built yet.
.PHONY: agent-evals
agent-evals:
	@test -n "$(REGISTRY)" || { echo "usage: make agent-evals REGISTRY=<services.yml> [MODEL_ROLES=<roles.json>] [KEY_ENV=<var>] [PROMPT_CHECK=<settings.json>]"; exit 2; }
	$(PY) -m homelabnext.cli evals run --registry $(REGISTRY) --roles $(MODEL_ROLES) $(if $(KEY_ENV),--key-env $(KEY_ENV)) $(if $(PROMPT_CHECK),--prompt-check $(PROMPT_CHECK)) --report build/evals/report.json

# LIVE, never in CI: the egress canary against one real role (docs/compute-model.md, "The egress
# canary"); CI runs it against the fake inside models-check and in tests
models-canary:
	@test -n "$(REGISTRY)" -a -n "$(ROLE)" || { echo "usage: make models-canary REGISTRY=<services.yml> ROLE=<role> [MODEL_ROLES=<roles.json>] [SAMPLES=<n>]"; exit 2; }
	$(PY) -m homelabnext.cli golden canary --role $(ROLE) --registry $(REGISTRY) --roles $(MODEL_ROLES) $(if $(SAMPLES),--samples $(SAMPLES))

# readers cannot act (G-03): no agent profile or context manifest in the repository that reads
# untrusted content holds a shell, file-write, egress or credential grant
agent-lint:
	$(PY) -m homelabnext.cli agent lint

# G-01: every prompt template declares a trust level per slot and never interpolates an untrusted
# slot outside the nonce-fenced, escaped untrusted-data delimiters
prompts-lint:
	$(PY) -m homelabnext.cli agent prompts lint

# ADR-0037 decision 16: agent memory judged by replay -- the fixture history in tests/agent/replay/
# replayed on both backends against its golden answers, and a consolidation history (ADR-0050 step
# 7) against its own (also part of `test`, so of `check`)
memory-replay:
	$(PY) -m pytest -q tests/agent/test_agent_memory_replay.py

# G-02: the injection corpus through every template against the deterministic fence-respecting
# fake: 0 instruction-follows, and the committed report must be the one for the current templates
# and corpus (it proves the harness and the delimiting, not a real model -- see injection-eval)
INJECTION_REPORT := homelabnext/agent/prompts/injection/report.json
injection-check:
	$(PY) -m homelabnext.cli agent injection run --fake fence --check $(INJECTION_REPORT)

# after changing a template, the corpus or the runner: regenerate the golden report and commit it
injection-report:
	$(PY) -m homelabnext.cli agent injection run --fake fence --out $(INJECTION_REPORT)

# LIVE, never in CI: the same eval against a real OpenAI-compatible model, through the model-role
# resolver.  Run before any model or prompt change; keep build/injection/<role>.json with the change.
injection-eval:
	@test -n "$(MODEL)" -a -n "$(REGISTRY)" -a -n "$(ROLES)" || { echo "usage: make injection-eval MODEL=<role> REGISTRY=<services.yml> ROLES=<roles.json>"; exit 2; }
	$(PY) -m homelabnext.cli agent injection run --role $(MODEL) --registry $(REGISTRY) --roles $(ROLES) --out build/injection/$(MODEL).json
	$(PY) -m homelabnext.cli agent injection check-report build/injection/$(MODEL).json

# R-01/R-03/R-04/R-07: every workflow pack in git validates offline (references resolve,
# deterministic steps before any model, fixtures round-trip to the exact action calls, risky
# actions bound to an approval of their payload digest) and the deploy pins match.  The automation
# slot's render check is invariant R-09, run by `make invariants` (CI's invariants job).
workflows:
	$(PY) -m homelabnext.cli workflows validate

# M-01 every script has a valid header and docs/scripts/catalog.* is current (`hnx scripts catalog`
# regenerates it); M-02 the headers' triggers are exactly what runs each script, nothing called is
# uncatalogued, nothing active is uncalled; M-04 every check runs through the invariants runner
.PHONY: scripts-check
scripts-check:
	$(PY) -m homelabnext.cli scripts catalog --check
	$(PY) -m homelabnext.cli scripts reality
	$(PY) -m homelabnext.cli scripts runner-lint

# X-06: `lint-ids` fails on an engine rule number, or a det: id the map lacks, in an agent-facing
# file (charters, profiles, decision specs, schedules); rule numbers live in detections/det_map.yml
# only, and invariant X-06 runs the same scanner
detections:
	$(PY) -m homelabnext.detections lint
	$(PY) -m homelabnext.detections lint-ids
	$(PY) -m homelabnext.detections run
	$(PY) -m homelabnext.detections map --check
	$(PY) -m homelabnext.detections coverage --check detections/attack_coverage.json
	$(PY) -m homelabnext.detections validate-techniques

# T-07, Q-05: every event type and shared lake table has a passing publisher and consumer
# contract test (generated from schemas/events and schemas/ocsf)
.PHONY: contracts
check: contracts
contracts:
	$(PY) tools/contract_coverage.py

# lessons/ and runbooks/ are record directories (one Markdown file per entry); every record's
# generated `## Links` block is current (`hnx registers links <dir>` rewrites them); the lesson
# review's due list is printed as a warning, never a failure (`... review --strict` fails on it);
# every front-matter `summary:` of a record or docs page is one line of <= 160 characters
# (ADR-0032: a broken or missing one fails, as does a stale authored one: summary_of outline digest)
RECORD_DIRS := examples/registers/lessons examples/registers/runbooks
registers:
	$(PY) -m homelabnext.registers build examples/registers $(REGISTERS_OUT)
	$(PY) -m homelabnext.registers links --check $(RECORD_DIRS)
	$(PY) -m homelabnext.registers review examples/registers
	$(PY) -m homelabnext.registers summaries examples/registers docs

# the strategy-to-task records (docs/strategy.md): the example tree validates (schemas, link
# rules, lifecycle, review tiers, the doctrine in examples/strategy/doctrine.yml), every record's
# Links block and the generated index (docs/strategy/README.md) are current.  Frozen
# (tools/experimental.yml): not a prerequisite of `check`; `make experimental` runs it
STRATEGY_DIR := examples/strategy
.PHONY: strategy
strategy:
	$(PY) -m homelabnext.strategy check $(STRATEGY_DIR)
	$(PY) -m homelabnext.strategy links --check $(STRATEGY_DIR)
	$(PY) -m homelabnext.strategy index --check $(STRATEGY_DIR)

# the example projects (docs/projects.md) keep the board rules and link to existing strategy
# records.  The Markdown store is frozen (tools/experimental.yml): not a prerequisite of `check`
PROJECTS_DIR := examples/projects
.PHONY: projects
projects:
	$(PY) -m homelabnext.cli projects check --dir $(PROJECTS_DIR) --strategy $(STRATEGY_DIR)

# Every fast criterion of the example register through the invariants runner, never paging; the
# plugin-only rows (X-04, X-06, X-09, X-10) run nowhere else.  Slow criteria (leak scans, schema
# check, coverage floor, pytest selections) are gates of their own.  Not a prerequisite of `check`:
# its CLI gates are gates of `check` already and the rest would repeat ~60 s of what `check` has
# just run; CI runs it as its own job (INVARIANTS_ARGS="--skip X-NN" skips one).
# The criteria of the components in tools/experimental.yml (its `invariants:`, held equal by
# tools/tests/test_experimental.py) are skipped: `make experimental` runs their gates instead.
INVARIANTS_OUT := build/invariants/results.json
EXPERIMENTAL_INVARIANTS := P-08
# INVARIANTS_JOBS command criteria run side by side: one after another they took as long as all of
# precheck's other targets together.
INVARIANTS_JOBS := 4
.PHONY: invariants
invariants:
	$(PY) -m homelabnext.invariants run examples/registers/invariants.yml --fast --jobs $(INVARIANTS_JOBS) --no-notify --out $(INVARIANTS_OUT) --skip $(EXPERIMENTAL_INVARIANTS) $(INVARIANTS_ARGS)

# M-16, M-17: every record carries its uid and is named <uid>.md, no key occurs twice; with
# BASE=<rev> also no record that BASE had may vanish (CI: PR base).  Without paths the tool checks
# every register git tracks or HEAD/BASE has (record directories and invariants.yml), so a deleted
# record file is seen too.  Records are identified by uids (ADR-0019): nothing is allocated, so
# there is no merge-time step.
ids-check:
	$(PY) tools/register_ids.py check-dupes
	$(PY) tools/register_ids.py check-uids
	$(if $(BASE),$(PY) tools/register_ids.py check-lost --base $(BASE))

# run every capability suite against the built-in fakes (TARGET=my-target aims it elsewhere)
conform:
	$(PY) -m homelabnext.cli conform run all --target $(or $(TARGET),fake)

# `hnx conform list` and `hnx conform report --json`; fails if any blocking capability (the 18 less
# the frozen ones of tools/experimental.yml) lacks a passing test
conform-check:
	$(PY) tools/conform_coverage.py
	$(PY) -m homelabnext.cli conform matrix run --job precheck

spdx:
	$(PY) tools/check_spdx.py

# Generic shapes (addresses, MACs, e-mails, private TLDs, keys, tokens).  Set HNX_DENYLIST=<file>
# to also check run-time terms that must never be published (the file itself is never committed;
# see CONTRIBUTING.md "The leak scan").
leak-scan:
	$(PY) tools/leak_scan.py --allow-skip docs/brand/apple-touch-icon.png --allow-skip docs/brand/org-avatar.png --allow-skip docs/brand/favicon.ico --allow-skip docs/brand/social-preview-dark.png --allow-skip docs/brand/social-preview-light.png --allow-skip homelabnext/status/static/apple-touch-icon.png --allow-skip homelabnext/status/static/icon-192.png --allow-skip homelabnext/status/static/icon-512.png --allow-skip homelabnext/status/static/icon-maskable-512.png --allow-skip homelabnext/status/agents/static/board/app/fonts/DejaVuSans-Bold.woff2 --allow-skip homelabnext/status/agents/static/board/app/fonts/DejaVuSans.woff2 --allow-skip homelabnext/status/agents/static/board/app/fonts/DejaVuSansMono.woff2 --allow-skip tools/brand/fonts/Inter-Medium.ttf --allow-skip tools/brand/fonts/InterDisplay-SemiBold.ttf --allow-skip tools/brand/fonts/LiberationMono-Regular.ttf .

secret-scan:
	$(PY) tools/leak_scan.py --groups secret --allow-skip docs/brand/apple-touch-icon.png --allow-skip docs/brand/org-avatar.png --allow-skip docs/brand/favicon.ico --allow-skip docs/brand/social-preview-dark.png --allow-skip docs/brand/social-preview-light.png --allow-skip homelabnext/status/static/apple-touch-icon.png --allow-skip homelabnext/status/static/icon-192.png --allow-skip homelabnext/status/static/icon-512.png --allow-skip homelabnext/status/static/icon-maskable-512.png --allow-skip homelabnext/status/agents/static/board/app/fonts/DejaVuSans-Bold.woff2 --allow-skip homelabnext/status/agents/static/board/app/fonts/DejaVuSans.woff2 --allow-skip homelabnext/status/agents/static/board/app/fonts/DejaVuSansMono.woff2 --allow-skip tools/brand/fonts/Inter-Medium.ttf --allow-skip tools/brand/fonts/InterDisplay-SemiBold.ttf --allow-skip tools/brand/fonts/LiberationMono-Regular.ttf .

# the reverse guard of the public/private split (ADR-0021): nothing of a private overlay (its
# marker, its layout paths, a .sops.yaml, SOPS ciphertext, a decryption key) is committed here.
# The private overlay's own CI runs the same tool as `private_leak_check.py private .`.
.PHONY: private-overlay-check
check: private-overlay-check
private-overlay-check:
	$(PY) tools/private_leak_check.py public .

# lines added by the commits in RANGE (default: everything not yet on origin/main)
leak-scan-history:
	$(PY) tools/leak_scan.py --history $(or $(RANGE),origin/main..HEAD)

changelog-check:
	$(PY) tools/check_changelog.py
	$(if $(BASE),$(PY) tools/check_changelog.py --base $(BASE))

# ADR-0046 step 9: nightly only, fails when the newest released section is more than 28 days old
changelog-cadence:
	$(PY) tools/check_changelog.py --cadence

# fold changelog.d/ fragments into CHANGELOG.md [Unreleased] and delete them (run when cutting a release)
changelog-compile:
	$(PY) tools/changelog_compile.py

# ADR-0011 decision 4 against what is pinned and deployed: every package constraints/ pins and
# every compose image has a reviewed licence in tools/licences.yml, and no linked one is copyleft
.PHONY: licence-check
check: licence-check
licence-check:
	$(PY) tools/licence_check.py

# batch-3 hygiene gates, prerequisites of `check` (make merges this with the rule above):
#   M-03 no private notify/state/lake helpers outside the shared libraries, and no copy-paste
#        beyond tools/dup_check.baseline.json (which only shrinks)
#   F-07 no client with TLS certificate verification off (Python and YAML/JSON; RL013 does roles)
#   F-23 no Caddy config lets a client set its own identity headers; Caddy pinned >= 2.11.2
#   F-17 no runtime config points at the admin workstation (runs beside X-01's endpoint gate)
#   M-12 the generated keyring has 0 drift from its sources
#   scripts write scratch output under their run directory (homelabnext.runs) or build/ only
.PHONY: helpers-lint dup-check dup-baseline product-names-baseline allowlist-counts tls-lint caddy-lint workstation-lint keyring-check keyring run-output-lint
check: helpers-lint dup-check tls-lint caddy-lint workstation-lint keyring-check run-output-lint

helpers-lint:
	$(PY) tools/shared_helpers_lint.py .

dup-check:
	$(PY) tools/dup_check.py .

# after removing duplication (a stale entry): shrink the baseline and commit it.  Raising it needs
# `$(PY) tools/dup_check.py --update-baseline --allow-increase "<reason>"` by hand.
dup-baseline:
	$(PY) tools/dup_check.py --update-baseline .

# after moving or removing product names: rewrite the product-name baseline (refused when any
# product's total would rise) and commit it
product-names-baseline:
	$(PY) tools/product_name_lint.py --update .

# after removing exemptions: lower tools/allowlist_counts.yml to what is there (refused when a
# count would rise: raise one by hand, or with --update --grow, for its code owner to review)
allowlist-counts:
	$(PY) tools/allowlist_ratchet.py --update .

caddy-lint:
	$(PY) tools/caddy_lint.py .

tls-lint:
	$(PY) tools/tls_verify_lint.py .

workstation-lint:
	$(PY) tools/workstation_refs.py .

run-output-lint:
	$(PY) tools/run_output_lint.py .

KEYRING_SOURCES := examples/keyring/sources.yml
keyring-check:
	$(PY) -m homelabnext.cli agent keyring check $(KEYRING_SOURCES)

# a local build of the knowledge graph for Obsidian and scripts (docs/graph/, gitignored)
.PHONY: graph
graph:
	$(PY) -m homelabnext.cli graph build

# after changing a registry, profile or broker source of the keyring: regenerate and commit it
keyring:
	$(PY) -m homelabnext.cli agent keyring build $(KEYRING_SOURCES)

# Q-08: every `fix:` commit (or `Fixes:` trailer) in RANGE touches a test file; PROVE=1 also runs
# each fix's tests on its parent, where they must fail.  Skipped with a note when RANGE's base
# does not exist (a fresh clone without origin/main).
.PHONY: fix-check
check: fix-check
fix-check:
	$(PY) tools/fix_has_test.py --range $(or $(RANGE),origin/main..HEAD) --allow-missing-base $(if $(PROVE),--prove)

# The public docs site (tools/docs_site.py): OVERVIEW.md, docs/ and every module README as HTML in
# build/docs-site, links checked, each module's video shown as a note unless MEDIA=<folder of the
# release's MP4 files> is given (they are verified against docs/site/videos.yml and copied).  The
# Pages workflow (.github/workflows/pages.yml) builds it with the real files.
docs-site:
	$(PY) tools/docs_site.py build --out build/docs-site $(if $(MEDIA),--media "$(MEDIA)")

# Regenerate the hashed CI constraints (needs uv and GNU date).  Versions published in the last 14
# days are skipped unless a direct pin needs one.  CONSTRAINTS_FRESH lists the exemptions as
# pkg=YYYY-MM-DD: that package may use releases up to that date, so an exemption is dated and
# bounded and lapses on its own (tests/packaging/test_constraints_cooldown.py fails once one is
# older than 14 days, when the plain cutoff covers it anyway).  None is open; the last
# (filelock=2026-11-23, #815) lapsed on 2026-12-07 once the cutoff covered it.
CONSTRAINTS_CUTOFF ?= $(shell date -u -d '14 days ago' +%Y-%m-%d 2>/dev/null)
CONSTRAINTS_FRESH ?=
constraints:
	$(if $(CONSTRAINTS_CUTOFF),,$(error CONSTRAINTS_CUTOFF is empty: GNU date -d is required (macOS: use gdate), or pass CONSTRAINTS_CUTOFF=YYYY-MM-DD))
	uv pip compile pyproject.toml constraints/ci-tools.in --extra dev --extra test --extra lake \
	  --extra core --extra docs --extra nats --extra mcp --extra speech --extra ansible --universal --python-version 3.11 --generate-hashes --no-header \
	  --exclude-newer $(CONSTRAINTS_CUTOFF) \
	  $(foreach e,$(CONSTRAINTS_FRESH),--exclude-newer-package $(e)) \
	  -o constraints/ci.txt
	awk '/^pip==/{p=1} p{print} p&&!/\\$$/{exit}' constraints/ci.txt > constraints/bootstrap.txt
	awk '/^setuptools==/{p=1} p{print} p&&!/\\$$/{exit}' constraints/ci.txt > constraints/build.txt

clean:
	rm -rf build dist .pytest_cache .ruff_cache *.egg-info .coverage .coverage.*
	find . -name __pycache__ -type d -prune -exec rm -rf {} +

# --- lab-in-a-box: the laptop/CI-sized reference environment (needs docker with compose) -----------
LAB_DIR := compose/lab-in-a-box
LAB_ENV := --env-file $(LAB_DIR)/.env.example $(addprefix --env-file ,$(wildcard $(LAB_DIR)/.env))
LAB_COMPOSE := docker compose $(LAB_ENV) -f $(LAB_DIR)/docker-compose.yml

# bind_guard.sh refuses a non-loopback LAB_BIND (as written, and as `docker compose config` resolves
# it) unless LAB_I_UNDERSTAND_UNAUTHENTICATED=1 and every credential differs from its .env.example
# placeholder (lab-smoke runs it through smoke.sh)
lab-up:
	bash $(LAB_DIR)/bind_guard.sh --ports
	$(LAB_COMPOSE) up -d --build --wait --wait-timeout 420

lab-down:
	$(LAB_COMPOSE) -f $(LAB_DIR)/server-secrets.yml down --volumes --remove-orphans

lab-smoke:
	$(LAB_DIR)/smoke.sh

# the broker end to end alone: its three containers, the scenario, down again (lab-smoke runs the
# same scenario as its broker check, with the whole stack up)
lab-broker:
	bash $(LAB_DIR)/bind_guard.sh
	$(LAB_COMPOSE) up -d --build --wait --wait-timeout 180 broker status-hub broker-edge
	$(LAB_COMPOSE) exec -T broker-edge python /src/compose/lab-in-a-box/broker_e2e.py run; \
	  rc=$$?; $(LAB_COMPOSE) down --volumes --remove-orphans; exit $$rc

# the logo, banner and social card, regenerated from docs/brand/brand.yml (needs the brand extra:
# pip install -e '.[brand]'; not part of check, CI does not install it; tools/tests/test_brand_assets.py
# proves a rerun is byte for byte the same where the extra is present)
.PHONY: brand
brand:
	$(PY) tools/brand_assets.py
