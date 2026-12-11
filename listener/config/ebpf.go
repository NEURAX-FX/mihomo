package config

import (
	"bytes"
	"encoding"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

type EBPF struct {
	Network    []string   `json:"network" yaml:"network"`
	UDPTimeout int64      `json:"udp-timeout" yaml:"udp-timeout"`
	TCPriority uint16     `json:"tc-priority" yaml:"tc-priority" inbound:"tc-priority,omitempty"`
	FakeIPICMP string     `json:"fakeip-icmp" yaml:"fakeip-icmp" inbound:"fakeip-icmp,omitempty"`
	Local      EBPFLocal  `json:"local" yaml:"local" inbound:"local,omitempty"`
	Shared     EBPFShared `json:"shared" yaml:"shared" inbound:"shared,omitempty"`
}

type EBPFLocal struct {
	Enable               *bool          `json:"enable" yaml:"enable" inbound:"enable,omitempty"`
	DataPlane            string         `json:"data-plane" yaml:"data-plane" inbound:"data-plane,omitempty"`
	CgroupPath           string         `json:"cgroup-path" yaml:"cgroup-path" inbound:"cgroup-path,omitempty"`
	NetnsFilter          *bool          `json:"netns-filter" yaml:"netns-filter" inbound:"netns-filter,omitempty"`
	BypassMark           []EBPFBypassMark `json:"bypass-mark" yaml:"bypass-mark" inbound:"bypass-mark,omitempty"`
	DNSMode              string         `json:"dns-mode" yaml:"dns-mode" inbound:"dns-mode,omitempty"`
	IPv6                 *bool          `json:"ipv6" yaml:"ipv6" inbound:"ipv6,omitempty"`
	BypassPrivateAddress *bool          `json:"bypass-private-address" yaml:"bypass-private-address" inbound:"bypass-private-address,omitempty"`
	BypassRuleSet        []string       `json:"bypass-rule-set" yaml:"bypass-rule-set" inbound:"bypass-rule-set,omitempty"`
	BypassExclude        []netip.Prefix `json:"bypass-exclude" yaml:"bypass-exclude" inbound:"bypass-exclude,omitempty"`
	IncludeUID           []uint32       `json:"include-uid" yaml:"include-uid" inbound:"include-uid,omitempty"`
	IncludeUIDRange      []string       `json:"include-uid-range" yaml:"include-uid-range" inbound:"include-uid-range,omitempty"`
	ExcludeUID           []uint32       `json:"exclude-uid" yaml:"exclude-uid" inbound:"exclude-uid,omitempty"`
	ExcludeUIDRange      []string       `json:"exclude-uid-range" yaml:"exclude-uid-range" inbound:"exclude-uid-range,omitempty"`
	IncludeAndroidUser   []int          `json:"include-android-user" yaml:"include-android-user" inbound:"include-android-user,omitempty"`
	IncludePackage       []string       `json:"include-package" yaml:"include-package" inbound:"include-package,omitempty"`
	ExcludePackage       []string       `json:"exclude-package" yaml:"exclude-package" inbound:"exclude-package,omitempty"`
	BypassPort           []uint16       `json:"bypass-port" yaml:"bypass-port" inbound:"bypass-port,omitempty"`
	BypassPortRange      []string       `json:"bypass-port-range" yaml:"bypass-port-range" inbound:"bypass-port-range,omitempty"`
}

type EBPFShared struct {
	Enable               *bool          `json:"enable" yaml:"enable" inbound:"enable,omitempty"`
	DataPlane            string         `json:"data-plane" yaml:"data-plane" inbound:"data-plane,omitempty"`
	DNSMode              string         `json:"dns-mode" yaml:"dns-mode" inbound:"dns-mode,omitempty"`
	Interface            []string       `json:"interface" yaml:"interface" inbound:"interface,omitempty"`
	DefaultInterface     bool           `json:"default-interface" yaml:"default-interface" inbound:"default-interface,omitempty"`
	IPv6                 *bool          `json:"ipv6" yaml:"ipv6" inbound:"ipv6,omitempty"`
	BypassPrivateAddress *bool          `json:"bypass-private-address" yaml:"bypass-private-address" inbound:"bypass-private-address,omitempty"`
	BypassRuleSet        []string       `json:"bypass-rule-set" yaml:"bypass-rule-set" inbound:"bypass-rule-set,omitempty"`
	BypassExclude        []netip.Prefix `json:"bypass-exclude" yaml:"bypass-exclude" inbound:"bypass-exclude,omitempty"`
	IncludeSourceCIDR    []netip.Prefix `json:"include-source-cidr" yaml:"include-source-cidr" inbound:"include-source-cidr,omitempty"`
	ExcludeSourceCIDR    []netip.Prefix `json:"exclude-source-cidr" yaml:"exclude-source-cidr" inbound:"exclude-source-cidr,omitempty"`
	IncludeMACAddress    []string       `json:"include-mac-address" yaml:"include-mac-address" inbound:"include-mac-address,omitempty"`
	ExcludeMACAddress    []string       `json:"exclude-mac-address" yaml:"exclude-mac-address" inbound:"exclude-mac-address,omitempty"`
	BypassPort           []uint16       `json:"bypass-port" yaml:"bypass-port" inbound:"bypass-port,omitempty"`
	BypassPortRange      []string       `json:"bypass-port-range" yaml:"bypass-port-range" inbound:"bypass-port-range,omitempty"`
}

func (c EBPF) String() string {
	builder := &strings.Builder{}
	builder.WriteString("network=")
	builder.WriteString(strings.Join(c.Network, ","))
	return builder.String()
}

// EBPFBypassMark configures one cgroup socket fwmark bypass rule. It decodes
// both the object form ({mark: 0x80000, mask: 0xff0000}, mask optional) and
// the compact scalar form ("0x80000/0xff0000", "255", or 0x80000).
type EBPFBypassMark struct {
	Mark *uint32 `json:"mark" yaml:"mark" inbound:"mark"`
	Mask *uint32 `json:"mask,omitempty" yaml:"mask,omitempty" inbound:"mask,omitempty"`
}

var (
	_ encoding.TextUnmarshaler = (*EBPFBypassMark)(nil)
	_ json.Unmarshaler         = (*EBPFBypassMark)(nil)
	_ yaml.Unmarshaler         = (*EBPFBypassMark)(nil)
)

func (m EBPFBypassMark) String() string {
	if m.Mark == nil {
		return "<missing mark>"
	}
	if m.Mask == nil {
		return fmt.Sprintf("0x%x", *m.Mark)
	}
	return fmt.Sprintf("0x%x/0x%x", *m.Mark, *m.Mask)
}

func (m *EBPFBypassMark) UnmarshalText(text []byte) error {
	raw := strings.TrimSpace(string(text))
	if raw == "" {
		return fmt.Errorf("empty bypass-mark rule")
	}
	markText, maskText, hasMask := strings.Cut(raw, "/")
	markValue, err := strconv.ParseUint(strings.TrimSpace(markText), 0, 32)
	if err != nil {
		return fmt.Errorf("invalid bypass-mark %q: %w", raw, err)
	}
	var mask *uint32
	if hasMask {
		maskText = strings.TrimSpace(maskText)
		if maskText == "" || strings.Contains(maskText, "/") {
			return fmt.Errorf("invalid bypass-mark %q", raw)
		}
		maskValue, err := strconv.ParseUint(maskText, 0, 32)
		if err != nil {
			return fmt.Errorf("invalid bypass-mark %q: %w", raw, err)
		}
		mask = new(uint32(maskValue))
	}
	m.Mark = new(uint32(markValue))
	m.Mask = mask
	return nil
}

func (m *EBPFBypassMark) UnmarshalYAML(value *yaml.Node) error {
	if value != nil && value.Kind == yaml.AliasNode && value.Alias != nil {
		value = value.Alias
	}
	if value == nil || value.Tag == "!!null" {
		return fmt.Errorf("invalid bypass-mark: null")
	}
	switch value.Kind {
	case yaml.ScalarNode:
		return m.UnmarshalText([]byte(value.Value))
	case yaml.MappingNode:
		var mark *uint32
		var mask *uint32
		for idx := 0; idx+1 < len(value.Content); idx += 2 {
			key := value.Content[idx].Value
			val := value.Content[idx+1]
			if val.Kind == yaml.AliasNode && val.Alias != nil {
				val = val.Alias
			}
			switch key {
			case "mark":
				v, err := parseBypassMarkYAMLUint32(val)
				if err != nil {
					return fmt.Errorf("invalid bypass-mark.mark: %w", err)
				}
				mark = &v
			case "mask":
				if val.Tag == "!!null" {
					continue
				}
				v, err := parseBypassMarkYAMLUint32(val)
				if err != nil {
					return fmt.Errorf("invalid bypass-mark.mask: %w", err)
				}
				mask = &v
			default:
				return fmt.Errorf("unknown bypass-mark field %q", key)
			}
		}
		if mark == nil {
			return fmt.Errorf("bypass-mark missing required field \"mark\"")
		}
		m.Mark = mark
		m.Mask = mask
		return nil
	default:
		return fmt.Errorf("invalid bypass-mark: expected {mark, mask} object or mark[/mask] string")
	}
}

func (m *EBPFBypassMark) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("invalid bypass-mark: null")
	}
	switch trimmed[0] {
	case '"':
		var text string
		if err := json.Unmarshal(trimmed, &text); err != nil {
			return err
		}
		return m.UnmarshalText([]byte(text))
	case '{':
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return err
		}
		var mark *uint32
		var mask *uint32
		for key, val := range raw {
			switch key {
			case "mark":
				v, err := parseBypassMarkJSONUint32(val)
				if err != nil {
					return fmt.Errorf("invalid bypass-mark.mark: %w", err)
				}
				mark = &v
			case "mask":
				if bytes.Equal(bytes.TrimSpace(val), []byte("null")) {
					continue
				}
				v, err := parseBypassMarkJSONUint32(val)
				if err != nil {
					return fmt.Errorf("invalid bypass-mark.mask: %w", err)
				}
				mask = &v
			default:
				return fmt.Errorf("unknown bypass-mark field %q", key)
			}
		}
		if mark == nil {
			return fmt.Errorf("bypass-mark missing required field \"mark\"")
		}
		m.Mark = mark
		m.Mask = mask
		return nil
	default:
		v, err := parseBypassMarkJSONUint32(trimmed)
		if err != nil {
			return fmt.Errorf("invalid bypass-mark: %w", err)
		}
		m.Mark = &v
		m.Mask = nil
		return nil
	}
}

func parseBypassMarkYAMLUint32(node *yaml.Node) (uint32, error) {
	if node == nil || node.Kind != yaml.ScalarNode || node.Tag == "!!null" {
		return 0, fmt.Errorf("expected uint32 value")
	}
	text := strings.TrimSpace(node.Value)
	if text == "" {
		return 0, fmt.Errorf("empty uint32 value")
	}
	v, err := strconv.ParseUint(text, 0, 32)
	if err != nil {
		return 0, err
	}
	return uint32(v), nil
}

func parseBypassMarkJSONUint32(raw json.RawMessage) (uint32, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, fmt.Errorf("expected uint32 value")
	}
	if trimmed[0] == '"' {
		var text string
		if err := json.Unmarshal(trimmed, &text); err != nil {
			return 0, err
		}
		text = strings.TrimSpace(text)
		if text == "" {
			return 0, fmt.Errorf("empty uint32 value")
		}
		v, err := strconv.ParseUint(text, 0, 32)
		if err != nil {
			return 0, err
		}
		return uint32(v), nil
	}
	var v uint32
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return 0, err
	}
	return v, nil
}
