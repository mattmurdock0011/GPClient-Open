#ifndef GPCLIENT_IOS_H
#define GPCLIENT_IOS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Rust -> Swift exported symbols (linked into PacketTunnelProvider & Main App)
char *gpclient_rust_version(void);
void gpclient_rust_free_string(char *ptr);
int32_t gpclient_rust_validate_start_json(const char *json_ptr);

// Swift -> Rust host hooks (implemented in IosVpnManager.swift & IosSecurityBridge.swift)
int32_t gpclient_swift_start_tunnel(const char *config_json);
int32_t gpclient_swift_stop_tunnel(void);
int32_t gpclient_swift_submit_otp(const char *code);
int32_t gpclient_swift_keychain_set(const char *account, const char *secret);
char *gpclient_swift_keychain_get(const char *account);
int32_t gpclient_swift_keychain_delete(const char *account);
int32_t gpclient_swift_biometric_available(void);
int32_t gpclient_swift_authenticate_biometric(const char *reason);
void gpclient_swift_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* GPCLIENT_IOS_H */
