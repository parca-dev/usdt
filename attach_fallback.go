// Copyright The Parca Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package usdt

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
)

// FallbackSpecMapName is the map that BPF programs built with
// -DUSDT_NO_ATTACH_COOKIE read their probe's spec from, instead of looking it
// up through the attach cookie.
const FallbackSpecMapName = "__bpf_usdt_fallback_spec"

var haveAttachCookie = sync.OnceValue(func() bool {
	return features.HaveProgramHelper(ebpf.Kprobe, asm.FnGetAttachCookie) == nil
})

// HaveAttachCookie reports whether the kernel supports bpf_get_attach_cookie
// for uprobes (Linux 5.15+). Without it, load BPF objects built with
// -DUSDT_NO_ATTACH_COOKIE and attach them with AttachUprobesFallback.
func HaveAttachCookie() bool { return haveAttachCookie() }

// NewFallbackProgram loads one instance of progSpec, which must come from a
// BPF object built with -DUSDT_NO_ATTACH_COOKIE, for probe p. The instance
// gets its own FallbackSpecMapName map holding p's argument spec, with
// userCookie as the value bpf_usdt_cookie() returns. maps resolves every
// other map the program references, for example ebpf.Collection.Maps.
//
// The spec depends only on p.Arguments, so callers may reuse an instance for
// every probe with the same program, Arguments, and userCookie.
func NewFallbackProgram(progSpec *ebpf.ProgramSpec, maps map[string]*ebpf.Map,
	p Probe, userCookie uint64) (*ebpf.Program, error) {
	spec := &Spec{}
	if p.Arguments != "" {
		// Like PopulateSpecMap: unparseable arguments are not fatal, the
		// probe just has no argument extraction.
		if s, err := ParseUSDTArguments(p.Arguments); err == nil {
			spec = s
		}
	}
	spec.Usdt_cookie = userCookie

	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Name:       "usdt_fb_spec",
		Type:       ebpf.Array,
		KeySize:    4,
		ValueSize:  uint32(unsafe.Sizeof(Spec{})),
		MaxEntries: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("create spec map: %w", err)
	}
	// The loaded program holds its own reference to the map.
	defer m.Close()
	zero := uint32(0)
	if err := m.Put(&zero, SpecToBytes(spec)); err != nil {
		return nil, fmt.Errorf("store spec: %w", err)
	}

	ps := progSpec.Copy()
	found := false
	for i := range ps.Instructions {
		ins := &ps.Instructions[i]
		if !ins.IsLoadFromMap() {
			continue
		}
		ref := ins.Reference()
		target := maps[ref]
		if ref == FallbackSpecMapName {
			target, found = m, true
		}
		if target == nil {
			return nil, fmt.Errorf("program %s: no map for reference %q", ps.Name, ref)
		}
		if err := ins.AssociateMap(target); err != nil {
			return nil, fmt.Errorf("program %s: associate map %q: %w", ps.Name, ref, err)
		}
	}
	if !found {
		return nil, fmt.Errorf("program %s does not reference %s; was it built with -DUSDT_NO_ATTACH_COOKIE?",
			ps.Name, FallbackSpecMapName)
	}
	return ebpf.NewProgram(ps)
}

// AttachUprobesFallback is AttachUprobes for kernels without attach cookies.
// progSpecs is parallel to probes and must come from a BPF object built with
// -DUSDT_NO_ATTACH_COOKIE; maps resolves the other maps they use. Each probe
// gets its own program instance (see NewFallbackProgram) carrying its spec
// and userCookies[i], attached with no cookie. No spec map entries are used.
// The returned ProbeLinks owns the instances and closes them on Close.
func AttachUprobesFallback(exe *link.Executable, probes []Probe, progSpecs []*ebpf.ProgramSpec,
	maps map[string]*ebpf.Map, userCookies []uint64) (*ProbeLinks, error) {
	if len(progSpecs) != len(probes) {
		return nil, fmt.Errorf("len(progSpecs)=%d != len(probes)=%d", len(progSpecs), len(probes))
	}

	pl := &ProbeLinks{}
	for i, p := range probes {
		var cookie uint64
		if i < len(userCookies) {
			cookie = userCookies[i]
		}
		prog, err := NewFallbackProgram(progSpecs[i], maps, p, cookie)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("load program for probe %s: %w", p.Name, err), pl.Close())
		}
		pl.Progs = append(pl.Progs, prog)
		l, err := exe.Uprobe(p.Name, prog, &link.UprobeOptions{
			Address:      p.Location,
			RefCtrOffset: p.SemaphoreOffset,
		})
		if err != nil {
			return nil, errors.Join(
				fmt.Errorf("attach probe %s at 0x%x: %w", p.Name, p.Location, err), pl.Close())
		}
		pl.Links = append(pl.Links, l)
	}
	return pl, nil
}
