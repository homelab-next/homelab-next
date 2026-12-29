// SPDX-License-Identifier: Apache-2.0

// Command unitdriver is the agent-runner suite's hands on the controller's unit launcher
// (conformance/fakes/agent_runner_unit.py; CI's unit-launcher job). It is not shipped and no
// deploy installs it.
//
//	unitdriver render REQUEST.json   # the suite as the deploy: one profile's template, to stdout
//	unitdriver polkit USER SLUG...   # the polkit rule for those profiles, to stdout
//	unitdriver run < REQUEST.json    # the suite as the controller: one attempt, its outcome to stdout
//	unitdriver helper pack|report RUN_ID   # as the controller: that run's helper unit, to its end
//	unitdriver helper retire               # as the controller: the retention unit, to its end
//	unitdriver handin RECORDS REQUEST ANSWER [REPORT]   # as the controller: one run's report
//
// handin is the controller's own hand-in (package runpack: the copies, the answer's end, the unit
// and the stored outcome) and prints the outcome's state and class.
// helper prints the unit's exit status (the controller's own launcher of the ADR-0068 helpers).
// run is the controller's own code path (runner/agent's RunPrepared): it writes the run's inputs,
// starts the run's unit over the system bus, stops it on SIGTERM (the suite's cancel), and reads
// how it ended. It runs as the controller's user, so the polkit rule is what lets it act.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/homelab-next/homelab-next/orchestrator/internal/runner"
	agent "github.com/homelab-next/homelab-next/orchestrator/internal/runner/agent"
	"github.com/homelab-next/homelab-next/orchestrator/internal/runpack"
)

// renderRequest is a template to render.
type renderRequest struct {
	Slug           string   `json:"slug"`
	Body           []string `json:"body"`
	GatewayURL     string   `json:"gateway_url"`
	GatewayAddrs   []string `json:"gateway_addrs"`
	ServerAddrs    []string `json:"server_addrs"`
	GrantsSHA256   string   `json:"grants_sha256"`
	ControllerUser string   `json:"controller_user"`
	MemoryMax      string   `json:"memory_max"`
	TasksMax       int      `json:"tasks_max"`
	CPUQuota       string   `json:"cpu_quota"`
	RuntimeMaxS    int      `json:"runtime_max_s"`
	PackInput      bool     `json:"pack_input"` // the provider claims contract 1.1
}

// runRequest is one attempt.
type runRequest struct {
	Spec          json.RawMessage   `json:"spec"`
	Inputs        map[string][]byte `json:"inputs"` // base64 in JSON
	GatewayURL    string            `json:"gateway_url"`
	GatewayWaitS  float64           `json:"gateway_wait_s"`
	UsageKeyFile  string            `json:"usage_key_file"`
	ExitClasses   map[string]string `json:"exit_classes"`
	MaxUsageBytes int64             `json:"max_usage_bytes"`
	Body          []string          `json:"body"`
	Mutant        string            `json:"mutant"`
	PackInput     bool              `json:"pack_input"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: unitdriver render FILE | polkit USER SLUG... | helper pack|report RUN_ID | helper retire | handin RECORDS REQUEST ANSWER [REPORT] | run")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "render":
		os.Exit(render(os.Args[2:]))
	case "polkit":
		if len(os.Args) < 4 {
			os.Exit(2)
		}
		os.Stdout.Write(agent.RenderPolkit(os.Args[2], os.Args[3:]))
	case "helper":
		os.Exit(helper(os.Args[2:]))
	case "handin":
		os.Exit(handin(os.Args[2:]))
	case "run":
		os.Exit(run(os.Stdin, os.Stdout))
	default:
		os.Exit(2)
	}
}

// helper starts one helper unit as the controller's launcher does and waits for its end.
func helper(args []string) int {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	units := &agent.PackUnits{}
	var status int
	var err error
	switch {
	case len(args) == 2 && args[0] == "pack":
		status, err = units.Launch(ctx, args[1], "")
	case len(args) == 2 && args[0] == "report":
		status, err = units.Report(ctx, args[1], "")
	case len(args) == 1 && args[0] == "retire":
		status, err = units.Retire(ctx)
	default:
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "unitdriver helper:", err)
		return 1
	}
	fmt.Println(status)
	return 0
}

// handin hands one finished run's report in as the controller does.
func handin(args []string) int {
	if len(args) != 3 && len(args) != 4 {
		return 2
	}
	files := make([][]byte, len(args)-1)
	for i, path := range args[1:] {
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "unitdriver handin:", err)
			return 2
		}
		files[i] = data
	}
	var req runpack.ReportRequest
	if err := json.Unmarshal(files[0], &req); err != nil {
		fmt.Fprintln(os.Stderr, "unitdriver handin:", err)
		return 2
	}
	units := &agent.PackUnits{}
	r := &runpack.Reporter{
		RecordsDir: args[0], Dir: agent.ReportDir(agent.DefaultInputRoot), Limit: time.Minute, Launch: units.Report,
		Logf: func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) },
	}
	if len(files) == 3 {
		if err := os.WriteFile(r.Copy(req.RunID), files[2], 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "unitdriver handin:", err)
			return 1
		}
	}
	state, class, ok := r.Report(context.Background(), req, string(files[1]))
	if !ok {
		return 1
	}
	fmt.Println(state, class)
	return 0
}

func render(args []string) int {
	if len(args) != 1 {
		return 2
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	var req renderRequest
	if err := json.Unmarshal(data, &req); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	var addrs, serverAddrs []netip.Addr
	for i, a := range append(append([]string{}, req.GatewayAddrs...), req.ServerAddrs...) {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		if i < len(req.GatewayAddrs) {
			addrs = append(addrs, ip)
		} else {
			serverAddrs = append(serverAddrs, ip)
		}
	}
	cfg := agent.RenderConfig{
		ControllerUser: req.ControllerUser, Body: req.Body, GatewayURL: req.GatewayURL, GatewayAddrs: addrs,
		InputRoot: agent.DefaultInputRoot, OutputRoot: agent.DefaultOutputRoot, ConfigRoot: agent.DefaultConfigRoot,
		CredStore: agent.DefaultCredStore, MemoryMax: req.MemoryMax, TasksMax: req.TasksMax, CPUQuota: req.CPUQuota,
		RuntimeMax: time.Duration(req.RuntimeMaxS) * time.Second, PackInput: req.PackInput,
	}
	out, err := agent.RenderTemplate(cfg, req.Slug, req.GrantsSHA256, serverAddrs)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	os.Stdout.Write(out)
	return 0
}

func run(in io.Reader, out io.Writer) int {
	var req runRequest
	if err := json.NewDecoder(io.LimitReader(in, 16<<20)).Decode(&req); err != nil {
		fmt.Fprintln(os.Stderr, "unitdriver run:", err)
		return 2
	}
	classes := map[int]runner.Class{}
	for k, v := range req.ExitClasses {
		code, err := strconv.Atoi(k)
		c, ok := runner.ParseClass(v)
		if err != nil || !ok {
			fmt.Fprintf(os.Stderr, "unitdriver run: exit class %s=%s\n", k, v)
			return 2
		}
		classes[code] = c
	}
	cfg := agent.Config{
		Launcher: agent.LauncherUnit, Body: req.Body, ExitClasses: classes, GatewayURL: req.GatewayURL,
		GatewayWait: time.Duration(req.GatewayWaitS * float64(time.Second)), MaxUsageBytes: req.MaxUsageBytes,
	}
	if req.PackInput {
		cfg.ContractVersion = agent.SpecVersionPack
	}
	if req.UsageKeyFile != "" {
		cfg.Gateway = agent.NewHTTPGateway(req.GatewayURL, req.UsageKeyFile)
	}
	if err := agent.SuiteMutant(&cfg, req.Mutant); err != nil {
		fmt.Fprintln(os.Stderr, "unitdriver run:", err)
		return 2
	}
	// the first line out says the unit started; the outcome follows
	agent.SuiteOnStart(&cfg, func() { fmt.Fprintln(out, "started") })
	r, err := agent.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "unitdriver run:", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	// the report file's copy, as the controller keeps it for its report helper
	reports, err := os.MkdirTemp("", "unitdriver-report-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "unitdriver run:", err)
		return 2
	}
	defer os.RemoveAll(reports)
	o := r.RunPrepared(ctx, req.Spec, req.Inputs, filepath.Join(reports, runpack.ReportCopyFile))
	if err := json.NewEncoder(out).Encode(o); err != nil {
		return 1
	}
	return 0
}
