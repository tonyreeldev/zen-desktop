//go:build darwin

#include <stdio.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Authorization.h>
#include <SystemConfiguration/SystemConfiguration.h>

#include "pacurl_darwin.h"

static void set_error(char *err, size_t err_len, const char *what) {
	snprintf(err, err_len, "%s: %s", what, SCErrorString(SCError()));
}

// clear_pac_url removes the automatic proxy configuration URL from each of the n named network
// services whose URL is exactly pac_url, so that a URL a user set themselves is left alone.
// networksetup can only turn the setting off, not empty it, so this edits the network
// preferences the way networksetup does internally, with the user's own authorization.
// It returns 0 on success; otherwise it writes a description to err.
int clear_pac_url(const char **names, int n, const char *pac_url, char *err, size_t err_len) {
	int ret = -1;
	AuthorizationRef auth = NULL;
	SCPreferencesRef prefs = NULL;
	CFArrayRef services = NULL;
	CFStringRef url = NULL;
	CFMutableSetRef wanted = NULL;
	Boolean locked = false, changed = false;

	if (AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &auth) != errAuthorizationSuccess) {
		snprintf(err, err_len, "create authorization");
		goto out;
	}
	prefs = SCPreferencesCreateWithAuthorization(NULL, CFSTR("Zen"), NULL, auth);
	if (!prefs) {
		set_error(err, err_len, "open network preferences");
		goto out;
	}
	if (!SCPreferencesLock(prefs, true)) {
		set_error(err, err_len, "lock network preferences");
		goto out;
	}
	locked = true;

	url = CFStringCreateWithCString(NULL, pac_url, kCFStringEncodingUTF8);
	wanted = CFSetCreateMutable(NULL, 0, &kCFTypeSetCallBacks);
	if (!url || !wanted) {
		snprintf(err, err_len, "allocate");
		goto out;
	}
	for (int i = 0; i < n; i++) {
		CFStringRef name = CFStringCreateWithCString(NULL, names[i], kCFStringEncodingUTF8);
		if (name) {
			CFSetAddValue(wanted, name);
			CFRelease(name);
		}
	}

	services = SCNetworkServiceCopyAll(prefs);
	if (!services) {
		set_error(err, err_len, "list network services");
		goto out;
	}
	for (CFIndex i = 0; i < CFArrayGetCount(services); i++) {
		SCNetworkServiceRef service = (SCNetworkServiceRef)CFArrayGetValueAtIndex(services, i);
		CFStringRef name = SCNetworkServiceGetName(service);
		if (!name || !CFSetContainsValue(wanted, name)) continue;

		SCNetworkProtocolRef protocol = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies);
		if (!protocol) continue;
		CFDictionaryRef config = SCNetworkProtocolGetConfiguration(protocol);
		CFTypeRef current = config ? CFDictionaryGetValue(config, kSCPropNetProxiesProxyAutoConfigURLString) : NULL;
		if (current && CFGetTypeID(current) == CFStringGetTypeID() && CFEqual(current, url)) {
			CFMutableDictionaryRef updated = CFDictionaryCreateMutableCopy(NULL, 0, config);
			int zero = 0;
			CFNumberRef disabled = CFNumberCreate(NULL, kCFNumberIntType, &zero);
			Boolean ok = updated && disabled;
			if (ok) {
				CFDictionaryRemoveValue(updated, kSCPropNetProxiesProxyAutoConfigURLString);
				CFDictionarySetValue(updated, kSCPropNetProxiesProxyAutoConfigEnable, disabled);
				ok = SCNetworkProtocolSetConfiguration(protocol, updated);
			}
			if (updated) CFRelease(updated);
			if (disabled) CFRelease(disabled);
			if (!ok) {
				set_error(err, err_len, "update proxy settings");
				CFRelease(protocol);
				goto out;
			}
			changed = true;
		}
		CFRelease(protocol);
	}

	if (changed) {
		if (!SCPreferencesCommitChanges(prefs)) {
			set_error(err, err_len, "commit network preferences");
			goto out;
		}
		if (!SCPreferencesApplyChanges(prefs)) {
			set_error(err, err_len, "apply network preferences");
			goto out;
		}
	}
	ret = 0;

out:
	if (locked) SCPreferencesUnlock(prefs);
	if (services) CFRelease(services);
	if (wanted) CFRelease(wanted);
	if (url) CFRelease(url);
	if (prefs) CFRelease(prefs);
	if (auth) AuthorizationFree(auth, kAuthorizationFlagDefaults);
	return ret;
}
