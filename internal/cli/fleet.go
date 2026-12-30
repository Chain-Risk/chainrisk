/*
	Copyright 2026 Suman Mandal (GitHub: jijo-OO7)

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0
*/

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Chain-Risk/chainrisk/internal/format"
	"github.com/Chain-Risk/chainrisk/internal/graph"
	"github.com/Chain-Risk/chainrisk/internal/sanitize"
)

// FleetService summarizes one SBOM analyzed in fleet mode.
type FleetService struct {
	File          string `json:"file"`
	Format        string `json:"format,omitempty"`
	Packages      int    `json:"packages"`
	Edges         int    `json:"edges"`
	Cycles        int    `json:"cycles"`
	CopyleftCount int    `json:"copyleftCount,omitempty"`
	HealthGrade   string `json:"healthGrade"`
	HealthScore   int    `json:"healthScore"`
}

// FleetSharedPackage tracks a canonical package appearing across multiple services.
type FleetSharedPackage struct {
	Key           string   `json:"key"`
	ServiceCount  int      `json:"serviceCount"`
	MaxDownstream int      `json:"maxDownstream"`
	Services      []string `json:"services"`
}

// FleetReport summarizes cross-service shared dependency exposure.
type FleetReport struct {
	ServiceCount   int                  `json:"serviceCount"`
	Services       []FleetService       `json:"services"`
	SharedPackages []FleetSharedPackage `json:"sharedPackages"`
}

type fleetJSON struct {
	SchemaVersion string      `json:"schemaVersion"`
	Command       string      `json:"command"`
	Report        FleetReport `json:"report"`
}

// RunFleet scans multiple SBOM files (or all .json files in a directory) and
// ranks shared packages that appear across multiple services.
func RunFleet(inputs []string, stdout, stderr io.Writer, opts Options) error {
	if len(inputs) == 0 {
		return wrapSanitizedErr(errors.New("fleet requires at least one SBOM file or directory"))
	}
	fmtType, err := opts.formatType()
	if err != nil {
		return wrapSanitizedErr(err)
	}
	files, err := expandFleetInputs(inputs)
	if err != nil {
		return wrapSanitizedErr(err)
	}
	if len(files) == 0 {
		return wrapSanitizedErr(errors.New("no JSON SBOM files found in fleet inputs"))
	}

	buildOpts, err := opts.buildOptions()
	if err != nil {
		return wrapSanitizedErr(err)
	}

	top := opts.Top
	if top <= 0 {
		top = 10
	}

	type sharedAcc struct {
		services      map[string]struct{}
		maxDownstream int
	}
	shared := make(map[string]*sharedAcc)
	services := make([]FleetService, 0, len(files))

	for _, f := range files {
		doc, loadErr := loadSBOM(f, nil, opts)
		if loadErr != nil {
			return wrapParseErr(f, loadErr)
		}
		g, buildErr := graph.BuildGraph(doc, buildOpts)
		if buildErr != nil {
			return wrapSanitizedErr(fmt.Errorf("%s: %w", f, buildErr))
		}
		writeWarnings(stderr, g.Diagnostics.Warnings, opts.Quiet)

		m, metricsErr := g.ComputeMetrics(context.Background(), 5, graph.BlastOptions{
			MaxDepth: opts.MaxDepth,
			MaxNodes: opts.MaxNodes,
			Timeout:  opts.Timeout,
		})
		if metricsErr != nil {
			return wrapSanitizedErr(fmt.Errorf("%s: %w", f, metricsErr))
		}

		label := filepath.Base(f)
		services = append(services, FleetService{
			File:          label,
			Format:        m.Format,
			Packages:      m.PackageCount,
			Edges:         m.EdgeCount,
			Cycles:        m.CycleCount,
			CopyleftCount: m.CopyleftCount,
			HealthGrade:   m.HealthGrade,
			HealthScore:   m.HealthScore,
		})

		cps, cpErr := g.Chokepoints(context.Background(), 0, graph.BlastOptions{
			MaxDepth: opts.MaxDepth,
			MaxNodes: opts.MaxNodes,
			Timeout:  opts.Timeout,
		})
		if cpErr != nil {
			return wrapSanitizedErr(fmt.Errorf("%s: %w", f, cpErr))
		}
		for _, cp := range cps {
			key := graph.CanonicalPackageKey(g.Packages[cp.SPDXID])
			acc, ok := shared[key]
			if !ok {
				acc = &sharedAcc{services: make(map[string]struct{})}
				shared[key] = acc
			}
			acc.services[label] = struct{}{}
			if cp.TotalDownstream > acc.maxDownstream {
				acc.maxDownstream = cp.TotalDownstream
			}
		}
	}

	sharedList := make([]FleetSharedPackage, 0, len(shared))
	for key, acc := range shared {
		if len(acc.services) < 2 && len(files) > 1 {
			continue
		}
		svcs := make([]string, 0, len(acc.services))
		for s := range acc.services {
			svcs = append(svcs, s)
		}
		sort.Strings(svcs)
		sharedList = append(sharedList, FleetSharedPackage{
			Key:           key,
			ServiceCount:  len(svcs),
			MaxDownstream: acc.maxDownstream,
			Services:      svcs,
		})
	}
	sort.Slice(sharedList, func(i, j int) bool {
		if sharedList[i].ServiceCount != sharedList[j].ServiceCount {
			return sharedList[i].ServiceCount > sharedList[j].ServiceCount
		}
		if sharedList[i].MaxDownstream != sharedList[j].MaxDownstream {
			return sharedList[i].MaxDownstream > sharedList[j].MaxDownstream
		}
		return sharedList[i].Key < sharedList[j].Key
	})
	if len(sharedList) > top {
		sharedList = sharedList[:top]
	}

	rep := FleetReport{
		ServiceCount:   len(services),
		Services:       services,
		SharedPackages: sharedList,
	}

	var out []byte
	switch fmtType {
	case format.FormatJSON:
		out, err = format.MarshalJSON(fleetJSON{
			SchemaVersion: format.SchemaVersion,
			Command:       "fleet",
			Report:        rep,
		})
		if err != nil {
			return wrapSanitizedErr(err)
		}
	case format.FormatMarkdown:
		out = []byte(renderFleetMarkdown(rep))
	default:
		out = renderFleetText(rep, newPalette(opts.NoColor))
	}
	return writeOutput(stdout, out, opts)
}

func expandFleetInputs(inputs []string) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string
	for _, in := range inputs {
		info, err := os.Stat(in)
		if err != nil {
			return nil, err
		}
		if info.IsDir() {
			entries, err := os.ReadDir(in)
			if err != nil {
				return nil, err
			}
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
					continue
				}
				p := filepath.Join(in, e.Name())
				if _, dup := seen[p]; !dup {
					seen[p] = struct{}{}
					out = append(out, p)
				}
			}
			continue
		}
		if _, dup := seen[in]; !dup {
			seen[in] = struct{}{}
			out = append(out, in)
		}
	}
	sort.Strings(out)
	return out, nil
}

func renderFleetText(rep FleetReport, p palette) []byte {
	var buf bytes.Buffer
	_, _ = fmt.Fprintf(&buf, "\n%s %s (%d services)\n", p.cyan("▸"), p.bold("CHAINRISK FLEET EXPOSURE"), rep.ServiceCount)
	_, _ = fmt.Fprintf(&buf, "%s\n", p.dim(strings.Repeat("─", 64)))
	for _, s := range rep.Services {
		_, _ = fmt.Fprintf(&buf, "  • %s  %s  pkgs=%d edges=%d cycles=%d copyleft=%d\n",
			padRightRunes(truncateRunes(sanitize.Terminal(s.File), 24), 24),
			p.gradeColor(s.HealthGrade, fmt.Sprintf("%s(%d)", s.HealthGrade, s.HealthScore)),
			s.Packages, s.Edges, s.Cycles, s.CopyleftCount)
	}
	_, _ = fmt.Fprintf(&buf, "\n%s %s\n", p.cyan("▸"), p.bold("TOP SHARED DEPENDENCIES"))
	_, _ = fmt.Fprintf(&buf, "%s\n", p.dim(strings.Repeat("─", 64)))
	if len(rep.SharedPackages) == 0 {
		_, _ = fmt.Fprintf(&buf, "  %s\n", p.dim("(no shared packages across services)"))
	}
	for i, sp := range rep.SharedPackages {
		bar := p.yellow(renderBar(float64(sp.ServiceCount), float64(maxInt(1, rep.ServiceCount)), 12))
		_, _ = fmt.Fprintf(&buf, "  %d. %s  %s  %d/%d svcs  %s\n",
			i+1,
			padRightRunes(truncateRunes(sanitize.Terminal(sp.Key), 24), 24),
			bar, sp.ServiceCount, rep.ServiceCount,
			p.dim(fmt.Sprintf("maxImpact=%d", sp.MaxDownstream)))
	}
	_, _ = fmt.Fprintln(&buf)
	return buf.Bytes()
}

func renderFleetMarkdown(rep FleetReport) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "### ChainRisk Fleet Exposure (%d services)\n\n", rep.ServiceCount)
	b.WriteString("| Service | Format | Packages | Edges | Cycles | Copyleft | Health |\n| :--- | :--- | ---: | ---: | ---: | ---: | :---: |\n")
	for _, s := range rep.Services {
		_, _ = fmt.Fprintf(&b, "| `%s` | `%s` | %d | %d | %d | %d | **%s** (%d) |\n",
			sanitize.Terminal(s.File), sanitize.Terminal(s.Format), s.Packages, s.Edges, s.Cycles, s.CopyleftCount, sanitize.Terminal(s.HealthGrade), s.HealthScore)
	}
	if len(rep.SharedPackages) > 0 {
		b.WriteString("\n#### Shared Dependencies\n\n| Package | Services | Max Impact | Used By |\n| :--- | ---: | ---: | :--- |\n")
		for _, sp := range rep.SharedPackages {
			_, _ = fmt.Fprintf(&b, "| `%s` | %d/%d | %d | %s |\n",
				sanitize.Terminal(sp.Key), sp.ServiceCount, rep.ServiceCount, sp.MaxDownstream, sanitize.Terminal(strings.Join(sp.Services, ", ")))
		}
	}
	return b.String()
}
