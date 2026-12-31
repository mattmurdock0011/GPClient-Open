#ifndef GPCLIENT_IOS_H
#define GPCLIENT_IOS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Rust -> Swift exported symbols (linked into PacketTunnelProvider & Main App).
// Note: Swift -> Rust `@_cdecl` host hooks (`gpclient_swift_*`) are declared in Rust
// (`src-tauri/src/backend/ios_ffi.rs`) and omitted here to avoid Swift redeclaration errors
// when this header is imported as the Objective-C Bridging Header.
char *gpclient_rust_version(void);
void gpclient_rust_free_string(char *ptr);
int32_t gpclient_rust_validate_start_json(const char *json_ptr);

#ifdef __cplusplus
}
#endif

#endif /* GPCLIENT_IOS_H */
