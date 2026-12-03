//go:build darwin

#include <stdio.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Authorization.h>
#include <SystemConfiguration/SystemConfiguration.h>

#include "pacurl_darwin.h"

static void set_error(char *err, size_t err_len, const char *what) {
	snprintf(err, err_len, "%s: %s", what, SCErrorString(SCError()));
}

// is_zen_pac_url reports whether value is a PAC URL that Zen sets: http://127.0.0.1:<port>/proxy.pac?v=<n>.
static Boolean is_zen_pac_url(CFTypeRef value) {
	if (!value || CFGetTypeID(value) != CFStringGetTypeID()) return false;
	CFStringRef url = (CFStringRef)value;
	if (!CFStringHasPrefix(url, CFSTR("http://127.0.0.1:"))) return false;
	CFRange found = CFStringFind(url, CFSTR("/proxy.pac"), 0);
	return found.location != kCFNotFound;
}

// clear_services removes Zen's PAC URL from every network service in prefs and reports how many
// services had one. With apply false it only counts.
static int clear_services(SCPreferencesRef prefs, Boolean apply, char *err, size_t err_len) {
	CFArrayRef services = SCNetworkServiceCopyAll(prefs);
	if (!services) {
		set_error(err, err_len, "list network services");
		return -1;
	}

	int count = 0;
	for (CFIndex i = 0; i < CFArrayGetCount(services); i++) {
		SCNetworkServiceRef service = (SCNetworkServiceRef)CFArrayGetValueAtIndex(services, i);
		SCNetworkProtocolRef protocol = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies);
		if (!protocol) continue;
		CFDictionaryRef config = SCNetworkProtocolGetConfiguration(protocol);
		if (config && is_zen_pac_url(CFDictionaryGetValue(config, kSCPropNetProxiesProxyAutoConfigURLString))) {
			count++;
			if (apply) {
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
					CFRelease(services);
					return -1;
				}
			}
		}
		CFRelease(protocol);
	}
	CFRelease(services);
	return count;
}

// clear_zen_pac_urls removes the PAC URLs Zen left in the network settings. networksetup can only
// turn automatic proxy configuration off, not empty its URL, so the URL outlives Zen. Editing the
// settings needs an administrator password, so the settings are first read without authorization,
// and the password is only asked for when there is something to remove. URLs other than Zen's are
// left alone. It returns the number of services cleared, or -1 with a description in err.
int clear_zen_pac_urls(char *err, size_t err_len) {
	int ret = -1;
	AuthorizationRef auth = NULL;
	SCPreferencesRef prefs = NULL;
	Boolean locked = false;

	prefs = SCPreferencesCreate(NULL, CFSTR("Zen"), NULL);
	if (!prefs) {
		set_error(err, err_len, "open network preferences");
		goto out;
	}
	int found = clear_services(prefs, false, err, err_len);
	CFRelease(prefs);
	prefs = NULL;
	if (found <= 0) {
		ret = found;
		goto out;
	}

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

	int cleared = clear_services(prefs, true, err, err_len);
	if (cleared < 0) goto out;
	if (cleared > 0) {
		if (!SCPreferencesCommitChanges(prefs)) {
			set_error(err, err_len, "commit network preferences");
			goto out;
		}
		if (!SCPreferencesApplyChanges(prefs)) {
			set_error(err, err_len, "apply network preferences");
			goto out;
		}
	}
	ret = cleared;

out:
	if (locked) SCPreferencesUnlock(prefs);
	if (prefs) CFRelease(prefs);
	if (auth) AuthorizationFree(auth, kAuthorizationFlagDefaults);
	return ret;
}
