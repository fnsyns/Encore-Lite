#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <dlfcn.h>
static id (*orig)(id, SEL, id);
static id safeUnit(id self, SEL _cmd, id str) {
    @try { return orig(self, _cmd, str); }
    @catch (NSException *e) {
        @try { return orig(self, _cmd, @"count"); } @catch (NSException *e2) { return nil; }
    }
}
__attribute__((constructor)) static void init(void) {
    NSString *p = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/healthfix.log"];
    [@"injected\n" writeToFile:p atomically:NO encoding:NSUTF8StringEncoding error:nil];
    dlopen("/System/Library/Frameworks/HealthKit.framework/HealthKit", RTLD_NOW);
    Class hk = objc_getClass("HKUnit");
    if (!hk) return;
    SEL sel = sel_registerName("unitFromString:");
    Method m = class_getClassMethod(hk, sel);
    if (!m) return;
    orig = (id (*)(id, SEL, id))method_getImplementation(m);
    method_setImplementation(m, (IMP)safeUnit);
}
