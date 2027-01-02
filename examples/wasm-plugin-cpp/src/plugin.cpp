/*
 * Minimal C++ WebAssembly Component Model plugin for Cordis (`cordis:plugin@1.0.0`).
 *
 * Implements `guest` (`apply`, `on-event`, `on-call`, `dispose`) using compact
 * binary `postcard` framing over the `host` byte-bus — never JSON.
 */

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

extern "C" {
#include "plugin.h"
}

namespace {

constexpr const char *kPluginName = "cordis-example-wasm-plugin-cpp";
constexpr size_t kMaxConfigDecodeDepth = 32;
std::string g_greeting = "Hello";

bool is_valid_utf8(const uint8_t *buf, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint8_t b0 = buf[i];
        if (b0 <= 0x7Fu) {
            i += 1;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1 >= len || (buf[i + 1] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 2;
        } else if (b0 == 0xE0u) {
            if (i + 2 >= len || buf[i + 1] < 0xA0u || buf[i + 1] > 0xBFu ||
                (buf[i + 2] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 3;
        } else if ((b0 >= 0xE1u && b0 <= 0xECu) || (b0 >= 0xEEu && b0 <= 0xEFu)) {
            if (i + 2 >= len || (buf[i + 1] & 0xC0u) != 0x80u ||
                (buf[i + 2] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 3;
        } else if (b0 == 0xEDu) {
            if (i + 2 >= len || buf[i + 1] < 0x80u || buf[i + 1] > 0x9Fu ||
                (buf[i + 2] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 3;
        } else if (b0 == 0xF0u) {
            if (i + 3 >= len || buf[i + 1] < 0x90u || buf[i + 1] > 0xBFu ||
                (buf[i + 2] & 0xC0u) != 0x80u || (buf[i + 3] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 4;
        } else if (b0 >= 0xF1u && b0 <= 0xF3u) {
            if (i + 3 >= len || (buf[i + 1] & 0xC0u) != 0x80u ||
                (buf[i + 2] & 0xC0u) != 0x80u || (buf[i + 3] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 4;
        } else if (b0 == 0xF4u) {
            if (i + 3 >= len || buf[i + 1] < 0x80u || buf[i + 1] > 0x8Fu ||
                (buf[i + 2] & 0xC0u) != 0x80u || (buf[i + 3] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

bool read_varint_u32(const uint8_t *buf, size_t len, size_t &offset, uint32_t &out) {
    uint32_t result = 0;
    uint32_t shift = 0;
    while (offset < len && shift < 35) {
        uint8_t byte = buf[offset++];
        if (shift == 28 && byte > 0x0Fu) {
            return false;
        }
        result |= static_cast<uint32_t>(byte & 0x7Fu) << shift;
        if ((byte & 0x80u) == 0) {
            out = result;
            return true;
        }
        shift += 7;
    }
    return false;
}

void write_varint_u32(std::vector<uint8_t> &out, uint32_t value) {
    do {
        uint8_t byte = static_cast<uint8_t>(value & 0x7Fu);
        value >>= 7;
        if (value != 0) {
            byte |= 0x80u;
        }
        out.push_back(byte);
    } while (value != 0);
}

bool read_postcard_string(const uint8_t *buf, size_t len, size_t &offset, std::string &out) {
    uint32_t str_len = 0;
    if (!read_varint_u32(buf, len, offset, str_len) || str_len > len - offset) {
        return false;
    }
    if (!is_valid_utf8(buf + offset, str_len)) {
        return false;
    }
    out.assign(reinterpret_cast<const char *>(buf + offset), str_len);
    offset += str_len;
    return true;
}

void write_postcard_string(std::vector<uint8_t> &out, std::string_view text) {
    write_varint_u32(out, static_cast<uint32_t>(text.size()));
    out.insert(out.end(), text.begin(), text.end());
}

std::string trim_ascii(std::string_view input, std::string_view fallback) {
    size_t start = 0;
    while (start < input.size() &&
           (input[start] == ' ' || input[start] == '\t' ||
            input[start] == '\r' || input[start] == '\n')) {
        ++start;
    }
    size_t end = input.size();
    while (end > start &&
           (input[end - 1] == ' ' || input[end - 1] == '\t' ||
            input[end - 1] == '\r' || input[end - 1] == '\n')) {
        --end;
    }
    if (start == end) {
        return std::string(fallback);
    }
    return std::string(input.substr(start, end - start));
}

bool skip_varint_u64(const uint8_t *buf, size_t len, size_t &offset) {
    uint32_t shift = 0;
    while (offset < len && shift < 70) {
        uint8_t byte = buf[offset++];
        if (shift == 63 && byte > 0x01u) {
            return false;
        }
        if ((byte & 0x80u) == 0) {
            return true;
        }
        shift += 7;
    }
    return false;
}

bool read_postcard_string_view(const uint8_t *buf, size_t len, size_t &offset, std::string_view &out) {
    uint32_t str_len = 0;
    if (!read_varint_u32(buf, len, offset, str_len) || str_len > len - offset) {
        return false;
    }
    if (!is_valid_utf8(buf + offset, str_len)) {
        return false;
    }
    out = std::string_view(reinterpret_cast<const char *>(buf + offset), str_len);
    offset += str_len;
    return true;
}

bool skip_wire_config_value(
    const uint8_t *buf,
    size_t len,
    size_t &offset,
    size_t depth,
    std::string_view *out_str,
    bool *out_is_str
) {
    if (out_is_str != nullptr) {
        *out_is_str = false;
    }
    if (depth > kMaxConfigDecodeDepth) {
        return false;
    }
    uint32_t tag = 0;
    if (!read_varint_u32(buf, len, offset, tag)) {
        return false;
    }
    switch (tag) {
        case 0:
            return true;
        case 1:
            if (offset >= len || buf[offset] > 1u) {
                return false;
            }
            ++offset;
            return true;
        case 2:
            return skip_varint_u64(buf, len, offset);
        case 3:
            if (len - offset < 8u) {
                return false;
            }
            offset += 8u;
            return true;
        case 4: {
            std::string_view text;
            if (!read_postcard_string_view(buf, len, offset, text)) {
                return false;
            }
            if (out_str != nullptr && out_is_str != nullptr) {
                *out_str = text;
                *out_is_str = true;
            }
            return true;
        }
        case 5: {
            uint32_t count = 0;
            if (!read_varint_u32(buf, len, offset, count) || count > len - offset) {
                return false;
            }
            for (uint32_t i = 0; i < count; ++i) {
                if (!skip_wire_config_value(buf, len, offset, depth + 1u, nullptr, nullptr)) {
                    return false;
                }
            }
            return true;
        }
        case 6: {
            uint32_t count = 0;
            if (!read_varint_u32(buf, len, offset, count) || count > (len - offset) / 2u) {
                return false;
            }
            for (uint32_t i = 0; i < count; ++i) {
                std::string_view key;
                if (!read_postcard_string_view(buf, len, offset, key) ||
                    !skip_wire_config_value(buf, len, offset, depth + 1u, nullptr, nullptr)) {
                    return false;
                }
            }
            return true;
        }
        default:
            return false;
    }
}

bool decode_wire_config_greeting(
    const uint8_t *buf,
    size_t len,
    std::string_view &out_greeting,
    bool &out_found
) {
    out_greeting = {};
    out_found = false;

    size_t offset = 0;
    uint32_t tag = 0;
    if (!read_varint_u32(buf, len, offset, tag) || tag != 6u) {
        return false;
    }
    uint32_t entry_count = 0;
    if (!read_varint_u32(buf, len, offset, entry_count) || entry_count > (len - offset) / 2u) {
        return false;
    }
    for (uint32_t i = 0; i < entry_count; ++i) {
        std::string_view key;
        if (!read_postcard_string_view(buf, len, offset, key)) {
            return false;
        }
        std::string_view val_str;
        bool is_str = false;
        if (!skip_wire_config_value(buf, len, offset, 1u, &val_str, &is_str)) {
            return false;
        }
        if (!out_found && is_str && key == "greeting") {
            out_greeting = val_str;
            out_found = true;
        }
    }
    return offset == len;
}

/*
 * Under the Component Model C ABI (wit-bindgen), exported functions take
 * ownership of pointer-bearing arguments and must release them before
 * returning. The host unit-test stub (`STUB_PLUGIN_H`) passes borrowed
 * stack/static buffers and omits `plugin_list_u8_free`.
 */
struct OwnedPluginString {
    plugin_string_t *value;

    explicit OwnedPluginString(plugin_string_t *v) : value(v) {}
    OwnedPluginString(const OwnedPluginString &) = delete;
    OwnedPluginString &operator=(const OwnedPluginString &) = delete;

    ~OwnedPluginString() {
#ifndef STUB_PLUGIN_H
        if (value != nullptr) {
            plugin_string_free(value);
        }
#endif
    }
};

struct OwnedPluginListU8 {
    plugin_list_u8_t *value;

    explicit OwnedPluginListU8(plugin_list_u8_t *v) : value(v) {}
    OwnedPluginListU8(const OwnedPluginListU8 &) = delete;
    OwnedPluginListU8 &operator=(const OwnedPluginListU8 &) = delete;

    ~OwnedPluginListU8() {
#ifndef STUB_PLUGIN_H
        if (value != nullptr) {
            plugin_list_u8_free(value);
        }
#endif
    }
};

}  // namespace

extern "C" {

bool exports_cordis_plugin_guest_apply(plugin_list_u8_t *config, plugin_string_t *err) {
    OwnedPluginListU8 config_guard(config);
    g_greeting = "Hello";
    if (config->len > 0) {
        std::string_view entry_greeting;
        bool found_greeting = false;
        if (decode_wire_config_greeting(config->ptr, config->len, entry_greeting, found_greeting)) {
            if (found_greeting) {
                g_greeting = trim_ascii(entry_greeting, "Hello");
            }
        } else {
            size_t offset = 0;
            std::string raw_greeting;
            if (!read_postcard_string(config->ptr, config->len, offset, raw_greeting) ||
                offset != config->len) {
                plugin_string_dup(err, "invalid postcard PluginConfig payload");
                return false;
            }
            g_greeting = trim_ascii(raw_greeting, "Hello");
        }
    }

    plugin_string_t svc;
    plugin_string_set(&svc, "example");
    return cordis_plugin_host_provide(&svc, err);
}

bool exports_cordis_plugin_guest_on_event(
    plugin_string_t *topic,
    plugin_list_u8_t *payload,
    plugin_string_t *err
) {
    OwnedPluginString topic_guard(topic);
    OwnedPluginListU8 payload_guard(payload);
    (void)err;
    return true;
}

bool exports_cordis_plugin_guest_on_call(
    plugin_string_t *service,
    plugin_string_t *method,
    plugin_list_u8_t *payload,
    plugin_list_u8_t *ret,
    plugin_string_t *err
) {
    OwnedPluginString service_guard(service);
    OwnedPluginString method_guard(method);
    OwnedPluginListU8 payload_guard(payload);

    std::string_view svc_name(reinterpret_cast<const char *>(service->ptr), service->len);
    if (svc_name != "example") {
        plugin_string_dup(err, "unknown service");
        return false;
    }

    std::string_view method_name(reinterpret_cast<const char *>(method->ptr), method->len);
    if (method_name == "request") {
        size_t offset = 0;
        std::string raw_name;
        uint32_t count = 0;
        if (!read_postcard_string(payload->ptr, payload->len, offset, raw_name) ||
            !read_varint_u32(payload->ptr, payload->len, offset, count) ||
            offset != payload->len) {
            plugin_string_dup(err, "invalid postcard PluginRequest payload");
            return false;
        }

        std::string name = trim_ascii(raw_name, "world");
        uint32_t next_count = (count == UINT32_MAX) ? UINT32_MAX : (count + 1u);
        std::string greeting = g_greeting + ", " + name + "!";

        std::vector<uint8_t> encoded;
        write_postcard_string(encoded, greeting);
        write_varint_u32(encoded, next_count);
        write_postcard_string(encoded, kPluginName);

        auto *heap_buf = static_cast<uint8_t *>(std::malloc(encoded.size()));
        if (heap_buf == nullptr) {
            plugin_string_dup(err, "out of memory");
            return false;
        }
        std::memcpy(heap_buf, encoded.data(), encoded.size());
        ret->ptr = heap_buf;
        ret->len = encoded.size();
        return true;
    }

    if (method_name == "host_greet") {
        plugin_string_t svc;
        plugin_string_t target_method;
        plugin_string_set(&svc, "greeter");
        plugin_string_set(&target_method, "greet");
        return cordis_plugin_host_call(&svc, &target_method, payload, ret, err);
    }

    plugin_string_dup(err, "unknown method");
    return false;
}

void exports_cordis_plugin_guest_dispose(void) {
    std::vector<uint8_t> encoded;
    write_postcard_string(encoded, kPluginName);
    plugin_string_t topic;
    plugin_list_u8_t data = { .ptr = encoded.data(), .len = encoded.size() };
    uint32_t delivered = 0;
    plugin_string_t err = {};
    plugin_string_set(&topic, "lifecycle:disposed");
    if (!cordis_plugin_host_emit(&topic, &data, &delivered, &err)) {
        plugin_string_free(&err);
    }
}

}  // extern "C"
