// EncoreInstaller15 (experiment 1): can the App Store deliver, and installd accept, an app that
// requires iOS 18 on iOS 15.4.1? This is a minimal, standalone port of the installer half of
// Encore-Lite (tweak/installer/EncoreInstaller.m) for that one question. It does NOT adapt apps:
// an installed app will very likely crash on launch. That is expected and is not a failure here.
//
// Deliberately left out versus the iOS 16/17 installer: TestFlight hooks, decrypt.day modes,
// forgetting waiting updates in appstored's database, and the "extension left behind" conflict
// workaround. Fewer hooks, fewer ways to break a system daemon during the experiment.
//
// Kill switch: create /private/var/tmp/encore-installer.off and restart installd/appstored
// (or just uninstall the package) to get the system's own behaviour back.
//
// GPL-3.0, same as the rest of Encore-Lite.
#import <Foundation/Foundation.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/log.h>
#include <string.h>
#include <unistd.h>

// The version reported to the App Store. 18.7/22H20 is what the iOS 16/17 installer reports:
// new enough for apps requiring iOS 18, old enough that its FairPlay data is not the iOS 26 kind.
// TODO(experiment): whether iOS 15's kernel can decrypt what the store sends for 18.7 is
// experiment 2; this experiment only needs delivery + install to succeed.
static NSString *const kVersion = @"18.7", *const kBuild = @"22H20";

static BOOL enabled(void) { return access("/private/var/tmp/encore-installer.off", F_OK) != 0; }

// Diagnostics: every hook installation and every override is logged twice, to os_log and to a
// plain file the tester can read back with Filza/NewTerm without a computer.
// TODO(experiment): appstored is sandboxed; it may not be able to write /private/var/tmp.
// installd (root, unsandboxed) should. If the file only has installd lines, that is why.
static void expLog(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);
static void expLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    os_log(OS_LOG_DEFAULT, "EncoreInstaller15[%{public}s]: %{public}@", getprogname(), line);
    int fd = open("/private/var/tmp/encore15-exp.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        NSString *stamped = [NSString stringWithFormat:@"%@ [%s] %@\n", NSDate.date, getprogname(), line];
        const char *utf8 = stamped.UTF8String;
        write(fd, utf8, strlen(utf8));
        close(fd);
    }
}

// Install a block as the implementation of an instance method. Returns the original IMP, or NULL
// when the class/selector does not exist on this OS -- on iOS 15.4.1 that answer is itself data,
// so every call site logs it.
static IMP hook(Class cls, const char *name, id block) {
    Method m = cls ? class_getInstanceMethod(cls, sel_registerName(name)) : NULL;
    IMP old = m ? method_setImplementation(m, imp_implementationWithBlock(block)) : NULL;
    expLog(@"hook %s.%s: %@", cls ? class_getName(cls) : "(no class)", name, old ? @"installed" : @"NOT FOUND");
    return old;
}

// ------------------------------------------------------------------------------------------------- installing

// Apple's own apps are left alone (same rule as tweak/AppleApps.h in the main package).
static BOOL thirdParty(id bundle) {
    SEL s = @selector(identifier);
    NSString *identifier = [bundle respondsToSelector:s] ? ((id (*)(id, SEL))objc_msgSend)(bundle, s) : nil;
    return [identifier isKindOfClass:NSString.class] && identifier.length > 10 &&
           [identifier rangeOfString:@"com.apple." options:NSAnchoredSearch | NSCaseInsensitiveSearch].location != 0;
}

// The installer also compares with 2.9.9 to recognize old Apple Watch layouts. That answer has
// to stay as it is (carried over from the iOS 16/17 installer).
static BOOL watchLayoutTest(id version) { return [[version description] isEqual:@"2.9.9"]; }

// Turn a "no" from the installer's version check into a "yes" for third-party bundles.
// TODO(experiment): on iOS 16/17 the three selectors below exist with these signatures.
// Whether iOS 15.4.1's InstalledContentLibrary has all three (and no fourth gate elsewhere,
// e.g. in installcoordinationd) is exactly what the hook-installation log lines will tell us.
static NSString *bundleID(id bundle) {
    SEL s = @selector(identifier);
    id value = [bundle respondsToSelector:s] ? ((id (*)(id, SEL))objc_msgSend)(bundle, s) : nil;
    return [value isKindOfClass:NSString.class] ? value : @"?";
}

// v0.2: log the original NSError before clearing it. In the 0.1.1 device run every version
// check was overridden yet installation still failed, and the log could not say which later
// gate refused, or with what error. Now every "no" we flip (and every "no" we leave) is
// recorded with domain/code/description.
static void logError(const char *where, id bundle, NSError *error) {
    if (!error) { expLog(@"%s: bundle=%@ refused without NSError", where, bundleID(bundle)); return; }
    expLog(@"%s: bundle=%@ error %@ %ld: %@", where, bundleID(bundle), error.domain, (long)error.code,
           error.localizedDescription);
    for (NSString *key in error.userInfo) {
        id value = error.userInfo[key];
        if ([value isKindOfClass:NSString.class] || [value isKindOfClass:NSNumber.class])
            expLog(@"%s:   userInfo %@ = %@", where, key, value);
        else if ([value isKindOfClass:NSError.class])
            expLog(@"%s:   userInfo %@ = %@ %ld: %@", where, key, ((NSError *)value).domain,
                   (long)((NSError *)value).code, ((NSError *)value).localizedDescription);
    }
}

static BOOL allow(BOOL answer, id bundle, id version, NSError *__autoreleasing *error, const char *where) {
    if (answer) return answer;
    if (error && *error) logError(where, bundle, *error);
    if (watchLayoutTest(version) || !enabled() || !thirdParty(bundle)) {
        expLog(@"allow: NOT overriding %s for bundle=%@", where, bundleID(bundle));
        return answer;
    }
    expLog(@"allow override in %s: bundle=%@ version=%@", where, bundleID(bundle), version);
    if (error) *error = nil;
    return YES;
}

// v0.2 diagnostics + wider net. The 0.1.1 run proved delivery and the MIBundle version checks
// pass on 15.4.1, but MIExtensionKitBundle does not exist there (it is the iOS 16+
// ExtensionKit-era class; on iOS 15 app extensions are PluginKit, MIPluginKitPluginBundle),
// and installation still failed after the version checks. So: try every candidate class name,
// hook the other applicability/metadata gates that older installd-bypass tweaks (LowerInstall
// lineage) needed, enumerate the installer classes' validate/install methods into the log, and
// generically hook BOOL+error methods whose names match the gates we care about. Every hook
// still only flips "no" to "yes" for third-party bundles via allow(), and logs the error first.

static BOOL nameMatchesGate(NSString *name) {
    for (NSString *word in @[@"validate", @"isApplicable", @"isMinimum", @"thinning", @"DeviceFamily",
                             @"WatchKit", @"hasNoConflicts", @"isCompatible"])
        if ([name containsString:word]) return YES;
    return NO;
}

// Hook one BOOL method whose last argument is NSError** (0-3 arguments before it), if its type
// encoding really has that shape. Returns YES when hooked.
static BOOL hookGate(Class cls, Method m) {
    SEL s = method_getName(m);
    const char *types = method_getTypeEncoding(m);
    unsigned args = method_getNumberOfArguments(m);   // includes self and _cmd
    if (!types || (types[0] != 'B' && types[0] != 'c') || args < 3 || args > 6) return NO;
    char last[64] = {0};
    method_getArgumentType(m, args - 1, last, sizeof(last));
    if (strcmp(last, "^@")) return NO;
    const char *where = sel_getName(s);
    __block IMP old = NULL;
    id block = nil;
    typedef NSError *__autoreleasing *Error;
    switch (args - 2) {   // arguments after self/_cmd; the last one is the error
        case 1: block = ^BOOL(id self, Error error) {
            return allow(((BOOL (*)(id, SEL, Error))old)(self, s, error), self, nil, error, where); }; break;
        case 2: block = ^BOOL(id self, id a, Error error) {
            return allow(((BOOL (*)(id, SEL, id, Error))old)(self, s, a, error), self, nil, error, where); }; break;
        case 3: block = ^BOOL(id self, id a, id b, Error error) {
            return allow(((BOOL (*)(id, SEL, id, id, Error))old)(self, s, a, b, error), self, nil, error, where); }; break;
        default: block = ^BOOL(id self, id a, id b, id c, Error error) {
            return allow(((BOOL (*)(id, SEL, id, id, id, Error))old)(self, s, a, b, c, error), self, nil, error, where); }; break;
    }
    old = method_setImplementation(m, imp_implementationWithBlock(block));
    expLog(@"hook %s.%s: installed (generic gate)", class_getName(cls), where);
    return old != NULL;
}

// Log every method of a class whose name mentions validation/installation, and hook the ones
// that look like gates. Only methods defined in the class itself, so inherited ones are hooked
// once, on the class that defines them.
static void scanClass(const char *name) {
    Class cls = objc_getClass(name);
    if (!cls) { expLog(@"class %s: NOT FOUND", name); return; }
    unsigned count = 0;
    Method *methods = class_copyMethodList(cls, &count);
    NSMutableArray *interesting = [NSMutableArray array];
    for (unsigned i = 0; i < count; i++) {
        NSString *sel = NSStringFromSelector(method_getName(methods[i]));
        if ([sel containsString:@"alidate"] || [sel containsString:@"erify"] ||
            [sel containsString:@"pplicable"] || [sel containsString:@"nstall"] ||
            [sel containsString:@"onflict"] || [sel containsString:@"hinning"] ||
            [sel containsString:@"atchKit"] || [sel containsString:@"inimum"])
            [interesting addObject:sel];
    }
    expLog(@"class %s: %u methods, interesting: %@", name, count,
           interesting.count ? [interesting componentsJoinedByString:@", "] : @"(none)");
    for (unsigned i = 0; i < count; i++) {
        NSString *sel = NSStringFromSelector(method_getName(methods[i]));
        // Already hooked explicitly above (with the version argument logged); do not wrap twice.
        if ([sel isEqual:@"isApplicableToOSVersion:error:"] ||
            [sel isEqual:@"isMinimumOSVersion:applicableToOSVersion:error:"] ||
            [sel isEqual:@"_isMinimumOSVersion:applicableToOSVersion:requiredOS:error:"]) continue;
        if (nameMatchesGate(sel)) hookGate(cls, methods[i]);
    }
    free(methods);
}

static void hookInstaller(void) {
    dlopen("/System/Library/PrivateFrameworks/InstalledContentLibrary.framework/InstalledContentLibrary", RTLD_LAZY);
    Class bundle = objc_getClass("MIBundle");
    typedef NSError *__autoreleasing *Error;
    {
        SEL s = sel_registerName("isApplicableToOSVersion:error:");
        __block IMP old = NULL;
        old = hook(bundle, sel_getName(s), ^BOOL(id self, id os, Error error) {
            return allow(((BOOL (*)(id, SEL, id, Error))old)(self, s, os, error), self, os, error, "isApplicableToOSVersion:");
        });
    }
    {
        SEL s = sel_registerName("isMinimumOSVersion:applicableToOSVersion:error:");
        __block IMP old = NULL;
        old = hook(bundle, sel_getName(s), ^BOOL(id self, id minimum, id os, Error error) {
            return allow(((BOOL (*)(id, SEL, id, id, Error))old)(self, s, minimum, os, error), self, os, error,
                         "isMinimumOSVersion:applicableToOSVersion:");
        });
    }
    {
        SEL s = sel_registerName("_isMinimumOSVersion:applicableToOSVersion:requiredOS:error:");
        __block IMP old = NULL;
        old = hook(bundle, sel_getName(s), ^BOOL(id self, id minimum, id os, unsigned long long required, Error error) {
            return allow(((BOOL (*)(id, SEL, id, id, unsigned long long, Error))old)(self, s, minimum, os, required, error),
                         self, os, error, "_isMinimumOSVersion:applicableToOSVersion:requiredOS:");
        });
    }
    // v0.2: scan every candidate installer class. This covers, among others:
    //  - MIPluginKitPluginBundle.validateBundleMetadataWithError: (the iOS 15 name for what
    //    iOS 16+ calls MIExtensionKitBundle; 0.1.1 proved the latter is absent on 15.4.1)
    //  - MIBundle.isApplicableToCurrentOSVersionWithError: / validateAppMetadataWithError: /
    //    validatePluginMetadataWithError: / thinningMatchesCurrentDeviceWithError: etc.
    //  - MIExecutableBundle.hasOnlyAllowedWatchKitAppInfoPlistKeysForWatchKitVersion:error:
    //    and hasNoConflictsWithOtherInstalledEntitiesForSigningInfo:error: (error 81 case;
    //    flipped here for third-party bundles and logged, unlike upstream's narrower rule --
    //    acceptable for a one-shot experiment, revisit before any real port)
    //  - MIInstallableBundle / MIInstaller validate/install methods (enumerated into the log
    //    even when their shape is not hooked, so the final refusal is identifiable)
    const char *candidates[] = {"MIBundle", "MIExecutableBundle", "MIInstallableBundle",
                                "MIPluginKitPluginBundle", "MIExtensionKitBundle",
                                "MIExtensionBundle", "MIInstaller", "MIDaemonConfiguration", NULL};
    for (int i = 0; candidates[i]; i++) scanClass(candidates[i]);
}

// ------------------------------------------------------------------------------------------------- downloading

// What Apple is told when an app is asked for. The device model stays truthful, so the store
// still sends the slice for this hardware (arm64e on the tester's A14 iPhone 12 mini).
static NSString *sRealVersion, *sRealBuild;      // before the hook, for the kill-switch case

static NSURLRequest *withStoreAgent(NSURLRequest *request) {
    NSString *agent = [request valueForHTTPHeaderField:@"User-Agent"];
    NSString *version = enabled() ? kVersion : sRealVersion, *build = enabled() ? kBuild : sRealBuild;
    if (!agent.length || !version.length || !build.length) return request;
    NSString *now = [agent stringByReplacingOccurrencesOfString:@"(?<![A-Za-z])iOS/[0-9.]+"
                                                     withString:[@"iOS/" stringByAppendingString:version]
                                                        options:NSRegularExpressionSearch
                                                          range:NSMakeRange(0, agent.length)];
    now = [now stringByReplacingOccurrencesOfString:@"(?<![A-Za-z])build/[0-9A-Za-z]+"
                                         withString:[@"build/" stringByAppendingString:build]
                                            options:NSRegularExpressionSearch
                                              range:NSMakeRange(0, now.length)];
    if ([now isEqual:agent]) return request;
    NSMutableURLRequest *copy = [request mutableCopy];
    [copy setValue:now forHTTPHeaderField:@"User-Agent"];
    return copy;
}

static NSURLRequest *withStoreVersion(NSURLRequest *request) {
    request = withStoreAgent(request);
    NSString *url = request.URL.absoluteString;
    if (!enabled() || ![url containsString:@"buyProduct"] || ![url containsString:@"buy.itunes.apple.com"] || !request.HTTPBody)
        return request;
    NSPropertyListFormat format = NSPropertyListXMLFormat_v1_0;
    NSMutableDictionary *body = [NSPropertyListSerialization propertyListWithData:request.HTTPBody
                                                                          options:NSPropertyListMutableContainers
                                                                           format:&format
                                                                            error:nil];
    if (![body isKindOfClass:NSDictionary.class]) return request;
    BOOL changed = NO;
    for (NSString *key in @[@"osVersion", @"mtOsVersion"]) if (body[key]) { body[key] = kVersion; changed = YES; }
    for (NSString *key in @[@"osBuildNumber", @"mtOsBuildNumber"]) if (body[key]) { body[key] = kBuild; changed = YES; }
    NSData *data = changed ? [NSPropertyListSerialization dataWithPropertyList:body format:format options:0 error:nil] : nil;
    if (!data) return request;
    expLog(@"buyProduct request rewritten to iOS %@ (%@)", kVersion, kBuild);
    NSMutableURLRequest *copy = [request mutableCopy];
    copy.HTTPBody = data;
    [copy setValue:[NSString stringWithFormat:@"%lu", (unsigned long)data.length] forHTTPHeaderField:@"Content-Length"];
    return copy;
}

// The version has to be the device's own (AMSDevice), not only what the purchase request says:
// changing only the requests was not enough on iOS 16 (the store still refused iOS 18 apps).
// TODO(experiment): AMSDevice/AMSURLSession and the productVersion/buildVersion class methods
// are assumed present on 15.4.1 as on 16/17; the hook log lines verify this on device.
static void hookStore(void) {
    dlopen("/System/Library/PrivateFrameworks/AppleMediaServices.framework/AppleMediaServices", RTLD_LAZY);
    Class device = object_getClass(objc_getClass("AMSDevice")), session = objc_getClass("AMSURLSession");
    for (NSString *name in @[@"productVersion", @"buildVersion"]) {
        SEL s = NSSelectorFromString(name);
        const BOOL build = [name isEqual:@"buildVersion"];
        NSString *real = [objc_getClass("AMSDevice") respondsToSelector:s]
                             ? ((id (*)(id, SEL))objc_msgSend)(objc_getClass("AMSDevice"), s) : nil;
        if (build) sRealBuild = [real copy]; else sRealVersion = [real copy];
        expLog(@"AMSDevice.%@ real value: %@", name, real);
        __block IMP old = NULL;
        old = hook(device, sel_getName(s), ^id(id self) {
            return enabled() ? (build ? kBuild : kVersion) : ((id (*)(id, SEL))old)(self, s);
        });
    }
    {
        SEL s = sel_registerName("dataTaskWithRequest:completionHandler:");
        __block IMP old = NULL;
        old = hook(session, sel_getName(s), ^id(id self, NSURLRequest *request, id handler) {
            return ((id (*)(id, SEL, id, id))old)(self, s, withStoreVersion(request), handler);
        });
    }
    {
        SEL s = sel_registerName("dataTaskWithRequest:");
        __block IMP old = NULL;
        old = hook(session, sel_getName(s), ^id(id self, NSURLRequest *request) {
            return ((id (*)(id, SEL, id))old)(self, s, withStoreVersion(request));
        });
    }
}

// ------------------------------------------------------------------------------------------------- store pages

static NSInteger number(id value) {     // a JSValue
    SEL s = sel_registerName("toInt32");
    if ([value respondsToSelector:s]) return ((int32_t (*)(id, SEL))objc_msgSend)(value, s);
    return [value respondsToSelector:@selector(integerValue)] ? [value integerValue] : NSIntegerMax;
}

// The scripts behind the store's pages ask the host whether the system is new enough for an app,
// and put a banner (instead of a download button) on its page when it is not. Only they get the
// newer answer. TODO(experiment): JetEngine.JSHostObject isOSAtLeast::: is the iOS 16/17 shape;
// on 15.4.1 the class or selector may differ -- if the log says NOT FOUND and the store page
// still shows "requires iOS 18", this is the first place to look.
static void hookPages(void) {
    dlopen("/System/Library/PrivateFrameworks/JetEngine.framework/JetEngine", RTLD_LAZY);
    SEL s = sel_registerName("isOSAtLeast:::");
    __block IMP old = NULL;
    old = hook(objc_getClass("JetEngine.JSHostObject"), sel_getName(s), ^BOOL(id self, id major, id minor, id patch) {
        if (((BOOL (*)(id, SEL, id, id, id))old)(self, s, major, minor, patch)) return YES;
        if (!enabled()) return NO;
        NSArray<NSString *> *newest = [kVersion componentsSeparatedByString:@"."];
        const NSInteger wanted = number(major), newestMajor = newest[0].integerValue, newestMinor = newest[1].integerValue;
        return (wanted < newestMajor || (wanted == newestMajor && number(minor) <= newestMinor));
    });
}

__attribute__((constructor)) static void start(void) {
    NSOperatingSystemVersion os = NSProcessInfo.processInfo.operatingSystemVersion;
    if (os.majorVersion != 15) return;      // experiment package: iOS 15 only, touch nothing else
    const char *process = getprogname();
    // Nothing while the App Store is still being loaded; hook its pages once it is up
    // (same deferral as the iOS 16/17 installer).
    if (!strcmp(process, "AppStore")) {
        dispatch_async(dispatch_get_main_queue(), ^{
            expLog(@"loaded, iOS %ld.%ld.%ld, enabled=%d", (long)os.majorVersion, (long)os.minorVersion,
                   (long)os.patchVersion, enabled());
            hookPages();
        });
        return;
    }
    @autoreleasepool {
        expLog(@"loaded, iOS %ld.%ld.%ld, enabled=%d", (long)os.majorVersion, (long)os.minorVersion,
               (long)os.patchVersion, enabled());
        hookInstaller();
        if (!strcmp(process, "appstored")) hookStore();
    }
}
