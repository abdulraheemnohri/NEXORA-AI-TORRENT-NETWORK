#ifndef NEXORA_H
#define NEXORA_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
uint32_t nexora_abi_version(void);
const char *nexora_version_string(void);
/* Returns 0 when the supplied UTF-8 TOML config is valid, otherwise a negative code. */
int32_t nexora_validate_config_toml(const uint8_t *data, size_t len);
/* Writes a 32-byte BLAKE3 digest to out. Returns 0 on success, otherwise -1. */
int32_t nexora_blake3(const uint8_t *data, size_t len, uint8_t *out, size_t out_len);
#ifdef __cplusplus
}
#endif
#endif
