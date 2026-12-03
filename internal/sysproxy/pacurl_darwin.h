#ifndef ZEN_SYSPROXY_PACURL_DARWIN_H
#define ZEN_SYSPROXY_PACURL_DARWIN_H

#include <stddef.h>

int clear_pac_url(const char **names, int n, const char *pac_url, char *err, size_t err_len);

#endif
