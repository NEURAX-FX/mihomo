//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"encoding/json"
	"testing"

	"github.com/metacubex/mihomo/common/structure"
	LC "github.com/metacubex/mihomo/listener/config"
	"go.yaml.in/yaml/v3"
)

func TestNetnsFilterScope(t *testing.T) {
	for _, test := range []struct {
		name    string
		options LC.EBPF
		want    bool
	}{
		{name: "default cgroup", want: true},
		{name: "explicit enable", options: LC.EBPF{Local: LC.EBPFLocal{NetnsFilter: boolPtr(true)}}, want: true},
		{name: "legacy opt out", options: LC.EBPF{Local: LC.EBPFLocal{NetnsFilter: boolPtr(false)}}},
		{name: "local TC", options: LC.EBPF{Local: LC.EBPFLocal{DataPlane: "tc", NetnsFilter: boolPtr(true)}}},
		{name: "shared only", options: LC.EBPF{Shared: LC.EBPFShared{Enable: boolPtr(true)}}},
		{name: "hybrid", options: LC.EBPF{Local: LC.EBPFLocal{Enable: boolPtr(true)}, Shared: LC.EBPFShared{Enable: boolPtr(true)}}, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			selection, err := normalizeDataPlanes(test.options)
			if err != nil {
				t.Fatal(err)
			}
			if selection.netnsFilter != test.want {
				t.Fatalf("filter=%v, want %v", selection.netnsFilter, test.want)
			}
		})
	}
}

func TestNetnsFilterDecoding(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		data, err := json.Marshal(map[string]any{"local": map[string]any{"netns-filter": enabled}})
		if err != nil {
			t.Fatal(err)
		}
		for name, decode := range map[string]func([]byte, any) error{"json": json.Unmarshal, "yaml": yaml.Unmarshal} {
			var options LC.EBPF
			if err = decode(data, &options); err != nil {
				t.Fatal(err)
			}
			if options.Local.NetnsFilter == nil || *options.Local.NetnsFilter != enabled {
				t.Fatalf("%s lost explicit %v", name, enabled)
			}
		}
		// ParseListener's structure decoder must preserve explicit false too.
		decoder := structure.NewDecoder(structure.Option{TagName: "inbound", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
		var options struct {
			Local LC.EBPFLocal `inbound:"local,omitempty"`
		}
		if err = decoder.Decode(map[string]any{"local": map[string]any{"netns-filter": enabled}}, &options); err != nil {
			t.Fatal(err)
		}
		if options.Local.NetnsFilter == nil || *options.Local.NetnsFilter != enabled {
			t.Fatalf("inbound decoder lost explicit %v", enabled)
		}
	}
}
