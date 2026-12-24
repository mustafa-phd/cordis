// Minimal Go (TinyGo WASI Preview 2) WebAssembly Component Model plugin for Cordis
// (`cordis:plugin@1.0.0`) implementing `guest` (`apply`, `on-event`, `on-call`, `dispose`)
// with binary `postcard` framing over the `host` byte-bus (zero JSON).
package main

import (
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"unicode/utf8"

	"go.bytecodealliance.org/cm"

	"cordis-example-wasm-plugin-go/internal/gen/cordis/plugin/guest"
	"cordis-example-wasm-plugin-go/internal/gen/cordis/plugin/host"
)

const (
	pluginName           = "cordis-example-wasm-plugin-go"
	maxConfigDecodeDepth = 32
)

var configuredGreeting = "Hello"

// PluginRequest mirrors the host postcard `PluginRequest { name: String, count: u32 }`.
type PluginRequest struct {
	Name  string
	Count uint32
}

// PluginResponse mirrors the host postcard `PluginResponse { greeting: String, count: u32, plugin: String }`.
type PluginResponse struct {
	Greeting string
	Count    uint32
	Plugin   string
}

func appendPostcardString(dst []byte, s string) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

func readPostcardString(src []byte) (string, []byte, error) {
	n, read := binary.Uvarint(src)
	if read <= 0 || n > math.MaxUint32 || n > uint64(len(src)-read) {
		return "", nil, errors.New("invalid postcard string length")
	}
	start := read
	end := read + int(n)
	if !utf8.Valid(src[start:end]) {
		return "", nil, errors.New("invalid UTF-8 in postcard string")
	}
	return string(src[start:end]), src[end:], nil
}

func decodePluginRequest(data []byte) (PluginRequest, error) {
	name, rest, err := readPostcardString(data)
	if err != nil {
		return PluginRequest{}, err
	}
	count, read := binary.Uvarint(rest)
	if read <= 0 || read != len(rest) || count > math.MaxUint32 {
		return PluginRequest{}, errors.New("invalid postcard u32 count")
	}
	return PluginRequest{Name: name, Count: uint32(count)}, nil
}

func encodePluginResponse(resp PluginResponse) []byte {
	out := make([]byte, 0, len(resp.Greeting)+len(resp.Plugin)+16)
	out = appendPostcardString(out, resp.Greeting)
	out = binary.AppendUvarint(out, uint64(resp.Count))
	out = appendPostcardString(out, resp.Plugin)
	return out
}

func readPostcardU32(src []byte) (uint32, []byte, error) {
	v, read := binary.Uvarint(src)
	if read <= 0 || v > math.MaxUint32 {
		return 0, nil, errors.New("invalid postcard u32 varint")
	}
	return uint32(v), src[read:], nil
}

func skipWireConfigValue(src []byte, depth int) (string, bool, []byte, error) {
	if depth > maxConfigDecodeDepth {
		return "", false, nil, errors.New("postcard WireConfigValue exceeds max depth")
	}
	tag, rest, err := readPostcardU32(src)
	if err != nil {
		return "", false, nil, err
	}
	switch tag {
	case 0:
		return "", false, rest, nil
	case 1:
		if len(rest) < 1 || rest[0] > 1 {
			return "", false, nil, errors.New("invalid postcard bool")
		}
		return "", false, rest[1:], nil
	case 2:
		_, read := binary.Uvarint(rest)
		if read <= 0 {
			return "", false, nil, errors.New("invalid postcard i64 varint")
		}
		return "", false, rest[read:], nil
	case 3:
		if len(rest) < 8 {
			return "", false, nil, errors.New("truncated postcard f64")
		}
		return "", false, rest[8:], nil
	case 4:
		s, next, err := readPostcardString(rest)
		if err != nil {
			return "", false, nil, err
		}
		return s, true, next, nil
	case 5:
		count, next, err := readPostcardU32(rest)
		if err != nil || uint64(count) > uint64(len(next)) {
			return "", false, nil, errors.New("invalid postcard config array")
		}
		for i := uint32(0); i < count; i++ {
			_, _, next, err = skipWireConfigValue(next, depth+1)
			if err != nil {
				return "", false, nil, err
			}
		}
		return "", false, next, nil
	case 6:
		count, next, err := readPostcardU32(rest)
		if err != nil || uint64(count) > uint64(len(next))/2 {
			return "", false, nil, errors.New("invalid postcard config object")
		}
		for i := uint32(0); i < count; i++ {
			_, next, err = readPostcardString(next)
			if err != nil {
				return "", false, nil, err
			}
			_, _, next, err = skipWireConfigValue(next, depth+1)
			if err != nil {
				return "", false, nil, err
			}
		}
		return "", false, next, nil
	default:
		return "", false, nil, errors.New("unknown postcard WireConfigValue tag")
	}
}

func decodeWireConfigGreeting(src []byte) (string, bool, error) {
	tag, rest, err := readPostcardU32(src)
	if err != nil || tag != 6 {
		return "", false, errors.New("expected postcard WireConfigValue::Object")
	}
	count, rest, err := readPostcardU32(rest)
	if err != nil || uint64(count) > uint64(len(rest))/2 {
		return "", false, errors.New("invalid postcard WireConfigValue::Object count")
	}
	greeting := ""
	found := false
	for i := uint32(0); i < count; i++ {
		var key string
		key, rest, err = readPostcardString(rest)
		if err != nil {
			return "", false, err
		}
		var valStr string
		var isStr bool
		valStr, isStr, rest, err = skipWireConfigValue(rest, 1)
		if err != nil {
			return "", false, err
		}
		if !found && isStr && key == "greeting" {
			greeting = valStr
			found = true
		}
	}
	if len(rest) != 0 {
		return "", false, errors.New("trailing bytes in postcard WireConfigValue")
	}
	return greeting, found, nil
}

func init() {
	guest.Exports.Apply = func(config cm.List[uint8]) cm.Result[string, struct{}, string] {
		configuredGreeting = "Hello"
		raw := config.Slice()
		if len(raw) > 0 {
			if greeting, found, err := decodeWireConfigGreeting(raw); err == nil {
				if found {
					if trimmed := strings.TrimSpace(greeting); trimmed != "" {
						configuredGreeting = trimmed
					}
				}
			} else {
				greeting, rest, strErr := readPostcardString(raw)
				if strErr != nil || len(rest) != 0 {
					return cm.Err[cm.Result[string, struct{}, string]]("invalid postcard PluginConfig payload")
				}
				if trimmed := strings.TrimSpace(greeting); trimmed != "" {
					configuredGreeting = trimmed
				}
			}
		}
		return host.Provide("example")
	}

	guest.Exports.OnEvent = func(_ string, _ cm.List[uint8]) cm.Result[string, struct{}, string] {
		return cm.OK[cm.Result[string, struct{}, string]](struct{}{})
	}

	guest.Exports.OnCall = func(service string, method string, payload cm.List[uint8]) cm.Result[string, cm.List[uint8], string] {
		if service != "example" {
			return cm.Err[cm.Result[string, cm.List[uint8], string]]("unknown service: " + service)
		}
		switch method {
		case "request":
			req, err := decodePluginRequest(payload.Slice())
			if err != nil {
				return cm.Err[cm.Result[string, cm.List[uint8], string]](err.Error())
			}
			name := strings.TrimSpace(req.Name)
			if name == "" {
				name = "world"
			}
			nextCount := req.Count
			if nextCount < math.MaxUint32 {
				nextCount++
			}
			resp := PluginResponse{
				Greeting: configuredGreeting + ", " + name + "!",
				Count:    nextCount,
				Plugin:   pluginName,
			}
			return cm.OK[cm.Result[string, cm.List[uint8], string]](cm.ToList(encodePluginResponse(resp)))
		case "host_greet":
			return host.Call("greeter", "greet", payload)
		default:
			return cm.Err[cm.Result[string, cm.List[uint8], string]]("unknown method: " + method)
		}
	}

	guest.Exports.Dispose = func() {
		encodedName := appendPostcardString(nil, pluginName)
		_ = host.Emit("lifecycle:disposed", cm.ToList(encodedName))
	}
}

func main() {}
