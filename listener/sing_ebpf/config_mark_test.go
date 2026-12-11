//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"encoding/json"
	"slices"
	"testing"

	ECommon "github.com/CHIZI-0618/sing-ebpf"
	"github.com/metacubex/mihomo/common/structure"
	LC "github.com/metacubex/mihomo/listener/config"
	"go.yaml.in/yaml/v3"
)

func TestParseBypassMarks(t *testing.T) {
	got, err := parseBypassMarks("local.bypass-mark", []LC.EBPFBypassMark{
		{Mark: new(uint32(0x80000)), Mask: new(uint32(0xff0000))},
		{Mark: new(uint32(255))},
		{Mark: new(uint32(0x100)), Mask: new(uint32(0x00000fff))},
		{Mark: new(uint32(524288)), Mask: new(uint32(16711680))}, // duplicate of 0x80000/0xff0000
		{Mark: new(uint32(255)), Mask: new(uint32(0xffffffff))},  // duplicate of omitted mask
		{Mark: new(uint32(0)), Mask: new(uint32(0xff0000))},      // zero mark with non-zero mask
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []ECommon.MarkMatch{
		{Mark: 0x80000, Mask: 0xff0000},
		{Mark: 255, Mask: 0xffffffff},
		{Mark: 0x100, Mask: 0xfff},
		{Mark: 0, Mask: 0xff0000},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("parsed = %+v, want %+v", got, want)
	}

	for _, invalid := range []LC.EBPFBypassMark{
		{},
		{Mask: new(uint32(0xff0000))},
		{Mark: new(uint32(0x80000)), Mask: new(uint32(0))},
		{Mark: new(uint32(0)), Mask: new(uint32(0))},
		{Mark: new(uint32(0x80001)), Mask: new(uint32(0xff0000))},
	} {
		if _, err := parseBypassMarks("local.bypass-mark", []LC.EBPFBypassMark{invalid}); err == nil {
			t.Fatalf("expected error for invalid mark rule %+v", invalid)
		}
	}

	tooMany := make([]LC.EBPFBypassMark, ECommon.MaxCgroupBypassMarks+1)
	for i := range tooMany {
		tooMany[i] = LC.EBPFBypassMark{Mark: new(uint32(i + 1))}
	}
	if _, err := parseBypassMarks("local.bypass-mark", tooMany); err == nil {
		t.Fatalf("expected error when exceeding MaxCgroupBypassMarks (%d)", ECommon.MaxCgroupBypassMarks)
	}
}

func TestBypassMarkDataPlaneValidation(t *testing.T) {
	rule := []LC.EBPFBypassMark{{Mark: new(uint32(0x80000)), Mask: new(uint32(0xff0000))}}
	if _, err := normalizeDataPlanes(LC.EBPF{
		Local: LC.EBPFLocal{
			DataPlane:  "cgroup",
			BypassMark: rule,
		},
	}); err != nil {
		t.Fatalf("cgroup with bypass-mark failed: %v", err)
	}

	if _, err := normalizeDataPlanes(LC.EBPF{
		Local: LC.EBPFLocal{
			DataPlane:  "tc",
			BypassMark: rule,
		},
	}); err == nil {
		t.Fatal("expected local.data-plane=tc with local.bypass-mark to fail")
	}

	// Disabled local scope must remain inert.
	if _, err := normalizeDataPlanes(LC.EBPF{
		Local: LC.EBPFLocal{
			Enable:     boolPtr(false),
			DataPlane:  "tc",
			BypassMark: rule,
		},
		Shared: LC.EBPFShared{Enable: boolPtr(true)},
	}); err != nil {
		t.Fatalf("disabled local scope should ignore bypass-mark: %v", err)
	}
}

func TestBypassMarkDecoding(t *testing.T) {
	want := []ECommon.MarkMatch{
		{Mark: 0x80000, Mask: 0xff0000},
		{Mark: 0x100, Mask: 0xfff},
		{Mark: 255, Mask: 0xffffffff},
		{Mark: 0x400, Mask: 0xffffffff},
	}

	yamlConfig := `
local:
  bypass-mark:
    - mark: 0x80000
      mask: 0xff0000
    - mark: "0x100"
      mask: "0x00000fff"
    - mark: 255
    - "0x80000/0xff0000"
    - "0x400"
`
	// Direct YAML unmarshaling into LC.EBPF.
	var yamlOpts LC.EBPF
	if err := yaml.Unmarshal([]byte(yamlConfig), &yamlOpts); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	gotYAML, err := parseBypassMarks("local.bypass-mark", yamlOpts.Local.BypassMark)
	if err != nil {
		t.Fatalf("parseBypassMarks(yaml): %v", err)
	}
	if !slices.Equal(gotYAML, want) {
		t.Fatalf("yaml parsed = %+v, want %+v", gotYAML, want)
	}

	// Real mihomo listener pipeline: YAML -> map[string]any -> structure.Decoder.
	var rawMap map[string]any
	if err := yaml.Unmarshal([]byte(yamlConfig), &rawMap); err != nil {
		t.Fatalf("yaml -> map: %v", err)
	}
	decoder := structure.NewDecoder(structure.Option{TagName: "inbound", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	var inboundOpts struct {
		Local LC.EBPFLocal `inbound:"local,omitempty"`
	}
	if err := decoder.Decode(rawMap, &inboundOpts); err != nil {
		t.Fatalf("inbound structure.Decode: %v", err)
	}
	gotInbound, err := parseBypassMarks("local.bypass-mark", inboundOpts.Local.BypassMark)
	if err != nil {
		t.Fatalf("parseBypassMarks(inbound): %v", err)
	}
	if !slices.Equal(gotInbound, want) {
		t.Fatalf("inbound parsed = %+v, want %+v", gotInbound, want)
	}

	// Direct JSON unmarshaling (object with numbers, object with hex strings, string shorthand, number).
	jsonConfig := `{
		"local": {
			"bypass-mark": [
				{"mark": 524288, "mask": 16711680},
				{"mark": "0x100", "mask": "0xfff"},
				{"mark": 255},
				"0x400"
			]
		}
	}`
	var jsonOpts LC.EBPF
	if err := json.Unmarshal([]byte(jsonConfig), &jsonOpts); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	gotJSON, err := parseBypassMarks("local.bypass-mark", jsonOpts.Local.BypassMark)
	if err != nil {
		t.Fatalf("parseBypassMarks(json): %v", err)
	}
	if !slices.Equal(gotJSON, want) {
		t.Fatalf("json parsed = %+v, want %+v", gotJSON, want)
	}

	// Object and string representations of the same rule marshal identically (EBPFOption.Equal).
	var objMark, strMark LC.EBPFBypassMark
	if err := yaml.Unmarshal([]byte("mark: 0x80000\nmask: 0xff0000\n"), &objMark); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte(`"0x80000/0xff0000"`), &strMark); err != nil {
		t.Fatal(err)
	}
	objJSON, _ := json.Marshal(objMark)
	strJSON, _ := json.Marshal(strMark)
	if string(objJSON) != string(strJSON) {
		t.Fatalf("marshaled mismatch: obj=%s str=%s", objJSON, strJSON)
	}

	// Invalid string syntax rejected during decoding.
	for _, badText := range []string{
		"",
		"   ",
		"0x80000/",
		"/0xff0000",
		"0x80000/0xff0000/0x1",
		"0x100000000/0xffffffff",
		"not-a-number",
		"-1",
	} {
		var m LC.EBPFBypassMark
		if err := m.UnmarshalText([]byte(badText)); err == nil {
			t.Fatalf("expected UnmarshalText error for %q", badText)
		}
	}

	// Invalid YAML object forms rejected during decoding.
	for _, badYAML := range []string{
		"mask: 0xff0000\n",
		"mark: null\nmask: 0xff0000\n",
		"mark: 0x80000\nmaks: 0xff0000\n",
		"mark: -1\n",
		"mark: 0x100000000\n",
		"[1, 2]\n",
	} {
		var m LC.EBPFBypassMark
		if err := yaml.Unmarshal([]byte(badYAML), &m); err == nil {
			t.Fatalf("expected yaml.Unmarshal error for %q", badYAML)
		}
	}

	// A null list item in YAML -> map -> structure.Decoder produces a zero
	// EBPFBypassMark (WeaklyTypedInput); parseBypassMarks must reject it.
	var nullElemMap map[string]any
	if err := yaml.Unmarshal([]byte("local:\n  bypass-mark:\n    - null\n"), &nullElemMap); err != nil {
		t.Fatalf("yaml.Unmarshal(null element): %v", err)
	}
	var nullElemOpts struct {
		Local LC.EBPFLocal `inbound:"local,omitempty"`
	}
	if err := decoder.Decode(nullElemMap, &nullElemOpts); err != nil {
		t.Fatalf("structure.Decode(null element): %v", err)
	}
	if _, err := parseBypassMarks("local.bypass-mark", nullElemOpts.Local.BypassMark); err == nil {
		t.Fatal("expected parseBypassMarks to reject null list element")
	}

	// Invalid JSON object forms rejected during decoding.
	for _, badJSON := range []string{
		`{"mask": 16711680}`,
		`{"mark": null, "mask": 16711680}`,
		`{"mark": 524288, "maks": 16711680}`,
		`{"mark": -1}`,
		`{"mark": 4294967296}`,
		`[1]`,
	} {
		var m LC.EBPFBypassMark
		if err := json.Unmarshal([]byte(badJSON), &m); err == nil {
			t.Fatalf("expected json.Unmarshal error for %q", badJSON)
		}
	}

	// Missing mark in structure.Decoder fails loudly.
	var missingMarkOpts struct {
		Local LC.EBPFLocal `inbound:"local,omitempty"`
	}
	if err := decoder.Decode(map[string]any{
		"local": map[string]any{
			"bypass-mark": []any{map[string]any{"mask": 0xff0000}},
		},
	}, &missingMarkOpts); err == nil {
		t.Fatal("expected structure.Decode error when object entry omits mark")
	}

	// Explicit mask: 0 in YAML -> structure.Decoder decodes mask=0, then parseBypassMarks rejects it.
	var zeroMaskMap map[string]any
	if err := yaml.Unmarshal([]byte("local:\n  bypass-mark:\n    - mark: 0x80000\n      mask: 0\n"), &zeroMaskMap); err != nil {
		t.Fatal(err)
	}
	var zeroMaskOpts struct {
		Local LC.EBPFLocal `inbound:"local,omitempty"`
	}
	if err := decoder.Decode(zeroMaskMap, &zeroMaskOpts); err != nil {
		t.Fatalf("structure.Decode(mask=0): %v", err)
	}
	if _, err := parseBypassMarks("local.bypass-mark", zeroMaskOpts.Local.BypassMark); err == nil {
		t.Fatal("expected parseBypassMarks to reject explicit mask: 0")
	}
}
