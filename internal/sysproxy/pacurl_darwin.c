//go:build darwin

#include <stdio.h>
#include <string.h>
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>

#include "pacurl_darwin.h"

// is_zen_pac_url reports whether value is a PAC URL that Zen sets: http://127.0.0.1:<port>/proxy.pac?v=<n>.
static Boolean is_zen_pac_url(CFTypeRef value) {
	if (!value || CFGetTypeID(value) != CFStringGetTypeID()) return false;
	CFStringRef url = (CFStringRef)value;
	if (!CFStringHasPrefix(url, CFSTR("http://127.0.0.1:"))) return false;
	CFRange found = CFStringFind(url, CFSTR("/proxy.pac"), 0);
	return found.location != kCFNotFound;
}

// list_zen_pac_services writes the IDs of the network services whose automatic proxy URL is
// Zen's to out, one per line. Reading the network preferences needs no authorization. It returns
// the number of services, or -1 with a description in out.
int list_zen_pac_services(char *out, size_t out_len) {
	out[0] = '\0';
	SCPreferencesRef prefs = SCPreferencesCreate(NULL, CFSTR("Zen"), NULL);
	if (!prefs) {
		snprintf(out, out_len, "open network preferences: %s", SCErrorString(SCError()));
		return -1;
	}
	CFArrayRef services = SCNetworkServiceCopyAll(prefs);
	if (!services) {
		snprintf(out, out_len, "list network services: %s", SCErrorString(SCError()));
		CFRelease(prefs);
		return -1;
	}

	int count = 0;
	size_t used = 0;
	for (CFIndex i = 0; i < CFArrayGetCount(services); i++) {
		SCNetworkServiceRef service = (SCNetworkServiceRef)CFArrayGetValueAtIndex(services, i);
		SCNetworkProtocolRef protocol = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies);
		if (!protocol) continue;
		CFDictionaryRef config = SCNetworkProtocolGetConfiguration(protocol);
		if (config && is_zen_pac_url(CFDictionaryGetValue(config, kSCPropNetProxiesProxyAutoConfigURLString))) {
			char id[128];
			CFStringRef sid = SCNetworkServiceGetServiceID(service);
			if (sid && CFStringGetCString(sid, id, sizeof(id), kCFStringEncodingUTF8)) {
				size_t n = strlen(id);
				if (used + n + 2 > out_len) {
					CFRelease(protocol);
					break;
				}
				memcpy(out + used, id, n);
				used += n;
				out[used++] = '\n';
				out[used] = '\0';
				count++;
			}
		}
		CFRelease(protocol);
	}
	CFRelease(services);
	CFRelease(prefs);
	return count;
}
