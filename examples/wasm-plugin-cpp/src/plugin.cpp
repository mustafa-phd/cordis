/*
 * Minimal C++ WebAssembly Component Model plugin for Cordis (`cordis:plugin@0.2.0`).
 *
 * Reads typed `config-entry` values directly during `lifecycle.init` and uses
 * compact binary `postcard` framing for custom event payloads — never JSON.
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
std::string g_greeting = "Hello";

bool read_varint_u32(const uint8_t *buf, size_t len, size_t &offset, uint32_t &out) {
    uint32_t result = 0;
    uint32_t shift = 0;
    while (offset < len && shift < 35) {
        uint8_t byte = buf[offset++];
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

}  // namespace

extern "C" {

bool exports_cordis_plugin_lifecycle_init(
    cordis_plugin_lifecycle_list_config_entry_t *config,
    plugin_list_u8_t *ret,
    plugin_string_t *err
) {
    g_greeting = "Hello";
    for (size_t i = 0; i < config->len; ++i) {
        const auto &entry = config->ptr[i];
        std::string_view key(reinterpret_cast<const char *>(entry.key.ptr), entry.key.len);
        if (key == "greeting" &&
            entry.value.tag == CORDIS_PLUGIN_TYPES_CONFIG_VALUE_STRING_VAL) {
            std::string_view val(
                reinterpret_cast<const char *>(entry.value.val.string_val.ptr),
                entry.value.val.string_val.len
            );
            g_greeting = trim_ascii(val, "Hello");
            break;
        }
    }

    ret->ptr = nullptr;
    ret->len = 0;
    (void)err;
    return true;
}

bool exports_cordis_plugin_lifecycle_on_event(
    plugin_string_t *event_name,
    plugin_list_u8_t *payload,
    plugin_list_u8_t *ret,
    plugin_string_t *err
) {
    std::string_view event(reinterpret_cast<const char *>(event_name->ptr), event_name->len);
    if (event == "request") {
        size_t offset = 0;
        std::string raw_name;
        uint32_t count = 0;
        if (!read_postcard_string(payload->ptr, payload->len, offset, raw_name) ||
            !read_varint_u32(payload->ptr, payload->len, offset, count)) {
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

    if (event == "host_greet") {
        plugin_string_t svc;
        plugin_string_t method;
        plugin_string_set(&svc, "greeter");
        plugin_string_set(&method, "greet");
        return cordis_plugin_service_call(&svc, &method, payload, ret, err);
    }

    ret->ptr = nullptr;
    ret->len = 0;
    return true;
}

bool exports_cordis_plugin_lifecycle_on_http_request(
    plugin_string_t *event_name,
    cordis_plugin_types_http_request_envelope_t *request,
    cordis_plugin_types_http_response_envelope_t *ret,
    plugin_string_t *err
) {
    (void)event_name;
    (void)request;
    (void)err;
    ret->status = 404;
    plugin_string_dup(&ret->status_text, "Not Found");
    ret->headers.ptr = nullptr;
    ret->headers.len = 0;
    ret->body.ptr = nullptr;
    ret->body.len = 0;
    return true;
}

bool exports_cordis_plugin_lifecycle_on_fs_watch(
    plugin_string_t *event_name,
    cordis_plugin_fs_watch_event_t *event,
    plugin_string_t *err
) {
    (void)event_name;
    (void)event;
    (void)err;
    return true;
}

bool exports_cordis_plugin_lifecycle_on_ssr_head(
    plugin_string_t *event_name,
    cordis_plugin_ssr_page_info_t *page,
    cordis_plugin_lifecycle_list_head_element_t *ret,
    plugin_string_t *err
) {
    (void)event_name;
    (void)page;
    (void)err;
    ret->ptr = nullptr;
    ret->len = 0;
    return true;
}

bool exports_cordis_plugin_lifecycle_on_ssr_slot(
    plugin_string_t *event_name,
    plugin_string_t *slot_name,
    cordis_plugin_lifecycle_list_config_entry_t *props,
    plugin_string_t *ret,
    plugin_string_t *err
) {
    (void)event_name;
    (void)slot_name;
    (void)props;
    (void)err;
    plugin_string_dup(ret, "");
    return true;
}

bool exports_cordis_plugin_lifecycle_dispose(plugin_string_t *err) {
    std::vector<uint8_t> encoded;
    write_postcard_string(encoded, kPluginName);
    plugin_string_t topic;
    plugin_list_u8_t data = { .ptr = encoded.data(), .len = encoded.size() };
    plugin_string_t emit_err;
    plugin_string_set(&topic, "lifecycle:disposed");
    if (!cordis_plugin_events_emit(&topic, &data, &emit_err)) {
        plugin_string_free(&emit_err);
    }
    (void)err;
    return true;
}

}  // extern "C"
