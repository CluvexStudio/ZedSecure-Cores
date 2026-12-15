#ifndef ZEDSCAN_H
#define ZEDSCAN_H

#include <stdbool.h>
#include <stdint.h>

typedef bool (*zedscan_protect_fn)(void *ctx, int64_t fd);

void *zedscan_start(const char *config_json, zedscan_protect_fn protect, void *ctx, char **error);
char *zedscan_poll(void *scan, int32_t wait_ms);
void zedscan_stop(void *scan);
void zedscan_free(void *scan);
char *zedscan_country_groups(const char *geoip_path, const char *codes);
char *zedscan_version(void);
void zedscan_string_free(char *s);

#endif
