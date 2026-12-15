// Certificate manager (Snowstore 2.25): import a signing certificate you bought (.p12 + password + .mobileprovision,
// or the .zip it came in), keep it, and sign new apps with it instead of the Apple ID.
// Loaded by its own LC_LOAD_WEAK_DYLIB (@executable_path/BSCerts.dylib), like BSNoVPN / BSZipIPA. BSStrip's offsets are untouched.
//
// Storage: <BSStore.docs>/Certificates/<id>/{cert.p12, cert.der, profile.mobileprovision, info.plist}; the .p12 password is
// in the Keychain (service "Snowstore Certificate", ThisDeviceOnly). Defaults: BSCertActive (id used for new apps),
// BSCertApps ({cacheDir: id}, apps installed with a certificate keep using it on refresh).
// Signing: hooks -[BSStore installSource:cache:forced:ctx:app:]. For a new app while a certificate is selected (or an app
// that was installed with one) it runs Benstore's own sign/install flow (compiled into this dylib) with the imported
// certificate and profile, and Benstore's own sl_device_install. Everything else (Snowstore itself, apps installed with
// an Apple ID) takes the original path. Apple ID sign-in is deferred until a job actually needs it (login:as: hook), so
// installs with a certificate work without an Apple ID.
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <unistd.h>
#include "sl.h"
#include "bscert_core.h"
#include "bscert_sign.h"

// Same layout as ctx_t in base-1.46/ios/BSStore.m (checked at runtime in h_connect).
typedef struct { sl_device dev; sl_session sess; sl_dev d; sl_identity id; int connected, logged, deferred, batch, dataOff, noCert; char acct[256]; } bs_ctx;

#define ACTIVE_KEY @"BSCertActive"
#define APPS_KEY @"BSCertApps"
#define KC_SERVICE @"Snowstore Certificate"

// ---------- Benstore's own functions (main executable) ----------
static int (*m_install)(sl_device *, const char *, sl_progress_fn, void *);
static int (*m_connect)(sl_device *);
static void (*m_close)(sl_device *);
static const char *(*m_err)(void);
static void (*m_log)(const char *, ...);
static int g_layout_bad;

static void clog_(const char *fmt, ...) {
  char buf[1024]; va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof buf, fmt, ap); va_end(ap);
  if (m_log) m_log("%s", buf); else NSLog(@"[Snowstore] %s", buf);
}
static void fwd_log(const char *msg, void *ctx) { (void)ctx; clog_("%s", msg); }
// The core copy in this dylib installs through Benstore's installer (lockdown or RemotePairing, whatever ctx->dev is set up for).
int sl_device_install(sl_device *dev, const char *ipa, sl_progress_fn prog, void *ctx) {
  if (!m_install) return sl_fail("Snowstore's installer isn't available");
  if (m_install(dev, ipa, prog, ctx)) return sl_fail("%s", m_err ? m_err() : "install failed");
  return 0;
}

static id store(void) { Class c = objc_getClass("BSStore"); return c ? ((id (*)(id, SEL))objc_msgSend)(c, sel_registerName("shared")) : nil; }
static NSString *S(const char *c) { return c ? ([NSString stringWithUTF8String:c] ?: @"(unreadable text)") : @"unknown error"; }

// ---------- storage ----------
static NSString *certs_dir(void) {
  NSString *docs = ((id (*)(id, SEL))objc_msgSend)(store(), sel_registerName("docs"));
  return [docs stringByAppendingPathComponent:@"Certificates"];
}
static NSString *cert_path(NSString *cid, NSString *file) { return [[certs_dir() stringByAppendingPathComponent:cid] stringByAppendingPathComponent:file]; }
static NSDictionary *kc_query(NSString *cid) { return @{(id)kSecClass: (id)kSecClassGenericPassword, (id)kSecAttrService: KC_SERVICE, (id)kSecAttrAccount: cid}; }
static BOOL kc_set(NSString *cid, NSString *pw) {
  SecItemDelete((__bridge CFDictionaryRef)kc_query(cid));
  NSMutableDictionary *a = [kc_query(cid) mutableCopy];
  a[(id)kSecValueData] = [pw dataUsingEncoding:NSUTF8StringEncoding];
  a[(id)kSecAttrAccessible] = (id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;   // background refresh after first unlock
  return SecItemAdd((__bridge CFDictionaryRef)a, NULL) == errSecSuccess;
}
static NSString *kc_get(NSString *cid) {
  NSMutableDictionary *q = [kc_query(cid) mutableCopy]; q[(id)kSecReturnData] = @YES; q[(id)kSecMatchLimit] = (id)kSecMatchLimitOne;
  CFTypeRef r = NULL; if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &r) != errSecSuccess || !r) return nil;
  NSData *d = CFBridgingRelease(r); return [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
}
static NSDictionary *cert_info(NSString *cid) { return cid ? [NSDictionary dictionaryWithContentsOfFile:cert_path(cid, @"info.plist")] : nil; }
static NSArray<NSDictionary *> *all_certs(void) {
  NSMutableArray *a = [NSMutableArray array];
  for (NSString *n in [NSFileManager.defaultManager contentsOfDirectoryAtPath:certs_dir() error:nil]) { NSDictionary *i = cert_info(n); if (i) [a addObject:i]; }
  [a sortUsingComparator:^NSComparisonResult(NSDictionary *x, NSDictionary *y) { return [x[@"added"] compare:y[@"added"]]; }];
  return a;
}
static NSString *active_id(void) { NSString *a = [NSUserDefaults.standardUserDefaults stringForKey:ACTIVE_KEY]; return cert_info(a) ? a : nil; }
static void set_active(NSString *cid) { [NSUserDefaults.standardUserDefaults setObject:cid forKey:ACTIVE_KEY]; }
static NSDictionary *app_map(void) { return [NSUserDefaults.standardUserDefaults dictionaryForKey:APPS_KEY] ?: @{}; }
static void map_app(NSString *cacheDir, NSString *cid) {
  if (!cacheDir.length) return; NSMutableDictionary *m = [app_map() mutableCopy]; m[cacheDir] = cid;
  [NSUserDefaults.standardUserDefaults setObject:m forKey:APPS_KEY];
}
static BOOL cert_capable(void) { return !g_layout_bad && (active_id() || app_map().count); }

// Status for the list. usable = can sign; *bad = the line should be red.
static NSString *cert_status(NSDictionary *i, BOOL *usable) {
  NSDate *now = NSDate.date; BOOL u = NO; NSString *s;
  NSDateFormatter *f = [NSDateFormatter new]; f.dateStyle = NSDateFormatterMediumStyle;
  if (![i[@"matches"] boolValue]) s = @"Profile doesn't include this certificate";
  else if ([i[@"certExpires"] compare:now] != NSOrderedDescending) s = [@"Certificate expired " stringByAppendingString:[f stringFromDate:i[@"certExpires"]]];
  else if ([i[@"profileExpires"] compare:now] != NSOrderedDescending) s = [@"Profile expired " stringByAppendingString:[f stringFromDate:i[@"profileExpires"]]];
  else if ([i[@"kind"] isEqual:@"App Store"]) s = @"App Store profile: can't install apps";
  else {
    u = YES; NSDate *e = [i[@"certExpires"] earlierDate:i[@"profileExpires"]];
    s = [NSString stringWithFormat:@"Valid until %@ · revocation not checked", [f stringFromDate:e]];
    if (![i[@"thisDevice"] boolValue]) s = [s stringByAppendingString:@" · this iPhone isn't in the profile"];
  }
  if (usable) *usable = u; return s;
}

// ---------- import ----------
// Returns nil and the new id, or an error. *badPassword when only the password was wrong.
static NSString *cert_import(NSData *p12, NSData *prof, NSString *pw, NSString **outId, BOOL *badPassword) {
  *badPassword = NO;
  NSData *hint = nil;   // iOS's reader handles every .p12 flavor; its certificate covers files whose cert bag is RC2
  CFArrayRef items = NULL;
  OSStatus st = SecPKCS12Import((__bridge CFDataRef)p12, (__bridge CFDictionaryRef)@{(id)kSecImportExportPassphrase: pw}, &items);
  if (st == errSecAuthFailed) { *badPassword = YES; return @"Wrong password for this .p12."; }
  if (st == errSecSuccess && items && CFArrayGetCount(items)) {
    NSDictionary *it = ((__bridge NSArray *)items)[0]; SecIdentityRef ident = (__bridge SecIdentityRef)it[(id)kSecImportItemIdentity];
    SecCertificateRef cr = NULL;
    if (ident && SecIdentityCopyCertificate(ident, &cr) == errSecSuccess && cr) { hint = CFBridgingRelease(SecCertificateCopyData(cr)); CFRelease(cr); }
  }
  if (items) CFRelease(items);
  bscert_p12 p; char err[512];
  int r = bscert_p12_open(p12.bytes, p12.length, pw.UTF8String, hint.bytes, hint.length, &p, err, sizeof err);
  if (r == BSCERT_BAD_PASSWORD) { *badPassword = YES; return @"Wrong password for this .p12."; }
  if (r) return [NSString stringWithFormat:@"Couldn't read the .p12: %s.", err];
  bscert_profile pr;
  if (bscert_profile_parse(prof.bytes, prof.length, &pr, err, sizeof err)) { bscert_p12_free(&p); return [NSString stringWithFormat:@"Couldn't read the .mobileprovision: %s.", err]; }
  NSString *udid = ((id (*)(id, SEL))objc_msgSend)(store(), sel_registerName("udid"));
  BOOL matches = bscert_profile_has_cert(prof.bytes, prof.length, p.cert_der, p.cert_len) && !strcmp(pr.team, p.info.ou);
  NSData *der = [NSData dataWithBytes:p.cert_der length:p.cert_len];
  NSString *cid = nil;   // the same certificate again: update it in place
  for (NSDictionary *i in all_certs()) if ([i[@"serial"] isEqual:S(p.info.serial)]) cid = i[@"id"];
  if (!cid) cid = NSUUID.UUID.UUIDString;
  NSDictionary *info = @{@"id": cid, @"name": S(p.info.cn), @"cn": S(p.info.cn), @"team": S(p.info.ou), @"org": S(p.info.org),
                         @"teamName": S(pr.team_name), @"serial": S(p.info.serial),
                         @"certExpires": [NSDate dateWithTimeIntervalSince1970:p.info.not_after],
                         @"profileName": S(pr.name), @"profileExpires": [NSDate dateWithTimeIntervalSince1970:pr.expires],
                         @"appID": S(pr.app_id), @"kind": S(pr.kind), @"matches": @(matches),
                         @"thisDevice": @(udid.length ? bscert_profile_has_device(prof.bytes, prof.length, udid.UTF8String) : 0),
                         @"added": NSDate.date};
  bscert_p12_free(&p);
  NSString *dir = [certs_dir() stringByAppendingPathComponent:cid];
  [NSFileManager.defaultManager createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
  NSDataWritingOptions o = NSDataWritingAtomic | NSDataWritingFileProtectionCompleteUntilFirstUserAuthentication;
  if (!kc_set(cid, pw) || ![p12 writeToFile:cert_path(cid, @"cert.p12") options:o error:nil] || ![der writeToFile:cert_path(cid, @"cert.der") options:o error:nil] ||
      ![prof writeToFile:cert_path(cid, @"profile.mobileprovision") options:o error:nil] || ![info writeToFile:cert_path(cid, @"info.plist") atomically:YES])
    return @"Couldn't save the certificate.";
  clog_("Certificates: imported %s (team %s, %s profile %s)", [info[@"cn"] UTF8String], [info[@"team"] UTF8String], pr.kind, pr.app_id);
  *outId = cid; return nil;
}
static void cert_delete(NSString *cid) {
  SecItemDelete((__bridge CFDictionaryRef)kc_query(cid));
  [NSFileManager.defaultManager removeItemAtPath:[certs_dir() stringByAppendingPathComponent:cid] error:nil];
  if ([[NSUserDefaults.standardUserDefaults stringForKey:ACTIVE_KEY] isEqual:cid]) set_active(nil);
}
// Identity for Benstore's signer (key only in memory). Caller frees idn->cert_der / idn->key_pem.
static NSString *cert_identity(NSString *cid, sl_identity *idn, NSData **prof) {
  memset(idn, 0, sizeof *idn);
  NSString *pw = kc_get(cid);
  if (!pw) return @"This certificate's password is missing from the Keychain. Delete the certificate in Settings → Certificates and import it again.";
  NSData *p12 = [NSData dataWithContentsOfFile:cert_path(cid, @"cert.p12")], *der = [NSData dataWithContentsOfFile:cert_path(cid, @"cert.der")];
  *prof = [NSData dataWithContentsOfFile:cert_path(cid, @"profile.mobileprovision")];
  if (!p12 || !*prof) return @"This certificate's files are missing. Import it again.";
  bscert_p12 p; char err[512];
  if (bscert_p12_open(p12.bytes, p12.length, pw.UTF8String, der.bytes, der.length, &p, err, sizeof err)) return [NSString stringWithFormat:@"Couldn't open the certificate: %s", err];
  idn->cert_der = p.cert_der; idn->cert_len = p.cert_len; idn->key_pem = p.key_pem;
  snprintf(idn->serial, sizeof idn->serial, "%s", p.info.serial);
  return nil;
}

// ---------- hooks: sign + install ----------
static NSString *(*orig_login)(id, SEL, bs_ctx *, NSString *);
static NSString *(*orig_src)(id, SEL, NSString *, NSString *, NSString *, bs_ctx *, id);
static NSString *(*orig_connect)(id, SEL, bs_ctx *);
static void (*orig_cleanup)(id, SEL, bs_ctx *);
static NSMutableDictionary *g_pending;   // ctx pointer -> Apple ID whose sign-in was deferred ("" = main)

static NSString *h_connect(id self, SEL _c, bs_ctx *c) {
  NSString *e = orig_connect(self, _c, c);
  if (!e && !g_layout_bad) {   // connect: sets exactly one of connected / deferred; anything else = different ctx_t layout
    BOOL ok = ((c->connected == 1) != (c->deferred == 1)) && (c->connected | c->deferred | c->logged | c->noCert | c->batch) <= 1;
    if (!ok) { g_layout_bad = 1; clog_("Certificates: this Snowstore build doesn't match the cert manager; imported certificates are off"); }
  }
  return e;
}
static NSString *h_login(id self, SEL _c, bs_ctx *c, NSString *email) {
  if (!cert_capable() || c->noCert) return orig_login(self, _c, c, email);
  @synchronized (g_pending) { g_pending[@((uintptr_t)c)] = email ?: @""; }
  return nil;   // signed in for real in h_src, only if this job ends up using the Apple ID
}
static void h_cleanup(id self, SEL _c, bs_ctx *c) { @synchronized (g_pending) { [g_pending removeObjectForKey:@((uintptr_t)c)]; } orig_cleanup(self, _c, c); }

static void prog_cb(int pct, const char *status, void *ctx) {
  ((void (*)(id, SEL, id, float))objc_msgSend)((__bridge id)ctx, sel_registerName("status:progress:"), S(status), pct / 100.f);
}
static BOOL dropped(NSString *e) {
  for (NSString *k in @[@"connection to device lost", @"AFC send failed", @"AFC receive failed", @"couldn't connect to com.apple", @"can't reach the iPhone", @"iPhone isn't connected", @"timed out"])
    if ([e containsString:k]) return YES;
  return NO;
}
static NSString *cert_install(id self, NSString *cid, NSString *src, NSString *cacheDir, NSString *forced, bs_ctx *c, id app) {
  if (c->deferred && !c->connected) return @"Installing with an imported certificate needs Wi-Fi for now. Connect to Wi-Fi (or turn off Cellular installs) and try again.";
  NSDictionary *info = cert_info(cid);
  if (!info) return @"The certificate this app was installed with was deleted from Snowstore. Import it again, or delete the app and add it again.";
  BOOL usable; NSString *st = cert_status(info, &usable);
  if (!usable) return [NSString stringWithFormat:@"Can't sign with \"%@\": %@.", info[@"name"], st];
  sl_identity ident; NSData *prof; NSString *e = cert_identity(cid, &ident, &prof); if (e) return e;
  bscert_profile pr; char err[256]; bscert_profile_parse(prof.bytes, prof.length, &pr, err, sizeof err);
  if (!pr.wildcard) {   // explicit App ID: only that bundle ID can be signed
    NSString *only = [S(pr.app_id) substringFromIndex:[S(pr.app_id) rangeOfString:@"."].location + 1];
    if (forced.length && ![forced isEqual:only]) { free(ident.cert_der); free(ident.key_pem); return [NSString stringWithFormat:@"This certificate's profile only covers %@.", only]; }
    forced = only;
  }
  bscert_signer s = {&ident, prof.bytes, prof.length, pr.team, pr.team_name};
  NSString *cache = ((id (*)(id, SEL, id))objc_msgSend)(self, sel_registerName("cachePath:"), cacheDir);
  clog_("Signing with certificate %s (team %s)", [info[@"name"] UTF8String], pr.team);
  char obid[600], name[256], ver[64]; int64_t exp = 0; int r;
  for (int t = 0; ; t++) {
    r = bscert_install_cached(&s, &c->dev, src.fileSystemRepresentation, cache.fileSystemRepresentation, forced.UTF8String, prog_cb, (__bridge void *)self,
                              obid, sizeof obid, name, sizeof name, ver, sizeof ver, &exp);
    if (!r) break;
    e = S(sl_err());
    if (t >= 3 || !dropped(e)) break;
    clog_("Connection hiccup (%s) — reconnecting and retrying (%d/3)", e.UTF8String, t + 1);
    if (m_close) m_close(&c->dev); usleep(800000);
    if (!((BOOL (*)(id, SEL))objc_msgSend)(self, sel_registerName("waitForVPN"))) { e = @"Lost the connection to this iPhone. Try again."; break; }
    if (m_connect && m_connect(&c->dev)) { e = S(m_err ? m_err() : NULL); break; }
  }
  free(ident.cert_der); if (ident.key_pem) { memset(ident.key_pem, 0, strlen(ident.key_pem)); free(ident.key_pem); }
  if (r) {
    if ([e containsString:@"MismatchedApplicationIdentifierEntitlement"])
      return [NSString stringWithFormat:@"This app is already on the iPhone signed by a different team. Delete it from the Home Screen first, then try again.\n\n(%@)", e];
    if ([e containsString:@"ApplicationVerificationFailed"])
      return [NSString stringWithFormat:@"iOS rejected the signature. The certificate may be revoked, or this iPhone isn't in its profile.\n\n(%@)", e];
    return ((id (*)(id, SEL, id))objc_msgSend)(self, sel_registerName("onPhone:"), e);
  }
  if (app) {
    [app setValue:S(obid) forKey:@"bundleID"]; [app setValue:S(name) forKey:@"name"]; [app setValue:S(ver) forKey:@"version"];
    [app setValue:exp ? [NSDate dateWithTimeIntervalSince1970:exp] : [NSDate dateWithTimeIntervalSinceNow:7 * 86400] forKey:@"expiry"];
    [app setValue:NSDate.date forKey:@"signedAt"];
  }
  map_app(cacheDir, cid);
  return nil;
}
static NSString *h_src(id self, SEL _c, NSString *src, NSString *cacheDir, NSString *bid, bs_ctx *c, id app) {
  NSString *cid = nil;
  if (!g_layout_bad && cacheDir.length && ![cacheDir isEqual:@"_self"]) {   // Snowstore itself always uses the Apple ID
    cid = app_map()[cacheDir];
    if (!cid && src.length) cid = active_id();   // a new app while a certificate is selected
  }
  if (cid) return cert_install(self, cid, src, cacheDir, bid, c, app);
  NSString *pending; @synchronized (g_pending) { pending = g_pending[@((uintptr_t)c)]; [g_pending removeObjectForKey:@((uintptr_t)c)]; }
  if (pending) { NSString *le = orig_login(self, sel_registerName("login:as:"), c, pending.length ? pending : nil); if (le) return le; }
  return orig_src(self, _c, src, cacheDir, bid, c, app);
}

// ---------- UI ----------
static UIViewController *top_vc(void) {
  UIWindow *w = nil;
  for (UIScene *s in UIApplication.sharedApplication.connectedScenes)
    if ([s isKindOfClass:UIWindowScene.class]) for (UIWindow *x in ((UIWindowScene *)s).windows) if (x.isKeyWindow) w = x;
  UIViewController *v = w.rootViewController; while (v.presentedViewController) v = v.presentedViewController; return v;
}
static void say(UIViewController *vc, NSString *title, NSString *msg) {
  UIAlertController *a = [UIAlertController alertControllerWithTitle:title message:msg preferredStyle:UIAlertControllerStyleAlert];
  [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
  [(vc ?: top_vc()) presentViewController:a animated:YES completion:nil];
}

@interface BSCertImporter : NSObject <UIDocumentPickerDelegate>
@property (weak) UIViewController *vc;
@property NSData *p12, *prof; @property NSMutableArray<NSString *> *candidates;
@property (copy) void (^done)(void);
+ (void)pickFrom:(UIViewController *)vc done:(void (^)(void))done;
+ (void)importURLs:(NSArray<NSURL *> *)urls from:(UIViewController *)vc done:(void (^)(void))done;
@end

@implementation BSCertImporter
static BSCertImporter *g_imp;   // the picker's delegate is weak
+ (void)pickFrom:(UIViewController *)vc done:(void (^)(void))done {
  BSCertImporter *i = [BSCertImporter new]; i.vc = vc; i.done = done; i.candidates = [NSMutableArray array]; g_imp = i; [i pick];
}
- (void)pick {
  NSMutableArray *types = [NSMutableArray arrayWithObject:UTTypeZIP];
  for (NSString *e in @[@"p12", @"pfx", @"mobileprovision"]) { UTType *t = [UTType typeWithFilenameExtension:e]; if (t) [types addObject:t]; }
  [types addObject:UTTypeData];
  UIDocumentPickerViewController *p = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:types asCopy:YES];
  p.allowsMultipleSelection = YES; p.delegate = self;
  [self.vc presentViewController:p animated:YES completion:nil];
}
+ (void)importURLs:(NSArray<NSURL *> *)urls from:(UIViewController *)vc done:(void (^)(void))done {
  BSCertImporter *i = [BSCertImporter new]; i.vc = vc ?: top_vc(); i.done = done; i.candidates = [NSMutableArray array]; g_imp = i; [i take:urls];
}
- (void)documentPicker:(UIDocumentPickerViewController *)c didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls { [self take:urls]; }
- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)c { g_imp = nil; }
- (void)take:(NSArray<NSURL *> *)urls {
  NSString *problem = nil;
  for (NSURL *u in urls) {
    BOOL sec = [u startAccessingSecurityScopedResource];
    NSData *d = [NSData dataWithContentsOfURL:u]; NSString *ext = u.pathExtension.lowercaseString;
    if (sec) [u stopAccessingSecurityScopedResource];
    if (!d) { problem = [@"Couldn't read " stringByAppendingString:u.lastPathComponent]; continue; }
    if ([ext isEqual:@"p12"] || [ext isEqual:@"pfx"]) self.p12 = d;
    else if ([ext isEqual:@"mobileprovision"]) self.prof = d;
    else if ([ext isEqual:@"txt"]) { char pw[8][128]; int n = bscert_password_candidates(d.bytes, d.length, pw, 8); for (int k = 0; k < n; k++) [self.candidates addObject:S(pw[k])]; }
    else {   // a zip (what certificate shops send): .p12 + .mobileprovision + often a password .txt, in any folder
      NSString *tmp = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString], *zp = [tmp stringByAppendingString:@".zip"];
      [d writeToFile:zp atomically:YES]; bscert_zip z; char err[256];
      if (bscert_zip_scan(zp.fileSystemRepresentation, tmp.fileSystemRepresentation, &z, err, sizeof err)) problem = [NSString stringWithFormat:@"%@: %s", u.lastPathComponent, err];
      else {
        if (z.p12[0]) self.p12 = [NSData dataWithContentsOfFile:S(z.p12)];
        if (z.profile[0]) self.prof = [NSData dataWithContentsOfFile:S(z.profile)];
        for (int k = 0; k < z.n_passwords; k++) [self.candidates addObject:S(z.passwords[k])];
        if (!z.n_p12 && !z.n_profiles) problem = [u.lastPathComponent stringByAppendingString:@" has no .p12 or .mobileprovision in it."];
      }
      [NSFileManager.defaultManager removeItemAtPath:tmp error:nil]; [NSFileManager.defaultManager removeItemAtPath:zp error:nil];
    }
  }
  if (!self.p12 || !self.prof) {
    NSString *missing = !self.p12 && !self.prof ? @"a .p12 and a .mobileprovision (or the .zip they came in)" : !self.p12 ? @"the .p12" : @"the .mobileprovision";
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Import Certificate" message:[NSString stringWithFormat:@"%@Now choose %@.", problem ? [problem stringByAppendingString:@"\n\n"] : @"", missing] preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:^(id x) { g_imp = nil; }]];
    [a addAction:[UIAlertAction actionWithTitle:@"Choose File" style:UIAlertActionStyleDefault handler:^(id x) { [self pick]; }]];
    [self.vc presentViewController:a animated:YES completion:nil]; return;
  }
  for (NSString *pw in self.candidates) if (bscert_p12_password_ok(self.p12.bytes, self.p12.length, pw.UTF8String) == 1) { [self finish:pw]; return; }
  [self askPassword:nil];
}
- (void)askPassword:(NSString *)why {
  UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Certificate Password" message:why ?: @"Enter the password for the .p12 (the shop sends it with the certificate)." preferredStyle:UIAlertControllerStyleAlert];
  [a addTextFieldWithConfigurationHandler:^(UITextField *f) { f.secureTextEntry = YES; f.placeholder = @"Password"; f.text = self.candidates.firstObject; }];
  [a addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:^(id x) { g_imp = nil; }]];
  [a addAction:[UIAlertAction actionWithTitle:@"Import" style:UIAlertActionStyleDefault handler:^(id x) { [self finish:a.textFields[0].text ?: @""]; }]];
  [self.vc presentViewController:a animated:YES completion:nil];
}
- (void)finish:(NSString *)pw {
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
    NSString *cid = nil; BOOL bad = NO; NSString *e = cert_import(self.p12, self.prof, pw, &cid, &bad);
    dispatch_async(dispatch_get_main_queue(), ^{
      if (bad) { [self askPassword:@"Wrong password. Try again."]; return; }
      if (e) { say(self.vc, @"Couldn't Import", e); g_imp = nil; return; }
      NSDictionary *i = cert_info(cid); BOOL usable; NSString *st = cert_status(i, &usable);
      if (usable && !active_id()) set_active(cid);   // first good certificate: use it right away
      if (self.done) self.done();
      say(self.vc, @"Certificate Imported", [NSString stringWithFormat:@"%@\nTeam %@\n%@%@", i[@"name"], i[@"team"], st,
                                             [active_id() isEqual:cid] ? @"\n\nNew apps will be signed with it." : @"\n\nSelect it in Settings → Certificates to use it."]);
      g_imp = nil;
    });
  });
}
@end

@interface BSCertsVC : UITableViewController
@end
@implementation BSCertsVC { NSArray<NSDictionary *> *_certs; }
- (instancetype)init { return [super initWithStyle:UITableViewStyleInsetGrouped]; }
- (void)viewDidLoad { [super viewDidLoad]; self.title = @"Certificates"; }
- (void)viewWillAppear:(BOOL)a { [super viewWillAppear:a]; [self reload]; }
- (void)reload { _certs = all_certs(); [self.tableView reloadData]; }
- (NSInteger)numberOfSectionsInTableView:(UITableView *)t { return 2; }
- (NSInteger)tableView:(UITableView *)t numberOfRowsInSection:(NSInteger)s { return s == 0 ? 1 + _certs.count : 1; }
- (NSString *)tableView:(UITableView *)t titleForHeaderInSection:(NSInteger)s { return s == 0 ? @"Sign New Apps With" : nil; }
- (NSString *)tableView:(UITableView *)t titleForFooterInSection:(NSInteger)s {
  return s == 0 ? @"Apps keep the certificate (or Apple ID) they were installed with when they're refreshed. Snowstore itself always uses your Apple ID. Swipe left to delete a certificate."
                : @"Choose the .zip your certificate came in, or the .p12 and .mobileprovision together. A password .txt in the zip is tried automatically. The password is kept in this iPhone's Keychain.";
}
- (UITableViewCell *)tableView:(UITableView *)t cellForRowAtIndexPath:(NSIndexPath *)ip {
  UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
  c.detailTextLabel.numberOfLines = 0; c.detailTextLabel.textColor = UIColor.secondaryLabelColor;
  if (ip.section == 1) { c.textLabel.text = @"Import Certificate…"; c.textLabel.textColor = self.view.tintColor; c.imageView.image = [UIImage systemImageNamed:@"square.and.arrow.down"]; return c; }
  NSString *active = active_id();
  if (ip.row == 0) {
    c.textLabel.text = @"Apple ID (free, 7 days)"; c.imageView.image = [UIImage systemImageNamed:@"person.crop.circle"];
    c.accessoryType = active ? UITableViewCellAccessoryNone : UITableViewCellAccessoryCheckmark; return c;
  }
  NSDictionary *i = _certs[ip.row - 1]; BOOL usable; NSString *st = cert_status(i, &usable);
  c.textLabel.text = i[@"name"]; c.imageView.image = [UIImage systemImageNamed:@"checkmark.seal"];
  c.detailTextLabel.text = [NSString stringWithFormat:@"Team %@%@ · %@ profile\n%@", i[@"team"], [i[@"teamName"] length] ? [@" (" stringByAppendingFormat:@"%@)", i[@"teamName"]] : @"", i[@"kind"], st];
  if (!usable) c.detailTextLabel.textColor = UIColor.systemRedColor;
  c.accessoryType = [active isEqual:i[@"id"]] ? UITableViewCellAccessoryCheckmark : UITableViewCellAccessoryNone;
  return c;
}
- (void)tableView:(UITableView *)t didSelectRowAtIndexPath:(NSIndexPath *)ip {
  [t deselectRowAtIndexPath:ip animated:YES];
  if (ip.section == 1) { __weak BSCertsVC *w = self; [BSCertImporter pickFrom:self done:^{ [w reload]; }]; return; }
  if (ip.row == 0) { set_active(nil); [self reload]; return; }
  NSDictionary *i = _certs[ip.row - 1]; BOOL usable; NSString *st = cert_status(i, &usable);
  if (!usable) { say(self, @"Can't Use This Certificate", st); return; }
  set_active(i[@"id"]); [self reload];
}
- (UISwipeActionsConfiguration *)tableView:(UITableView *)t trailingSwipeActionsConfigurationForRowAtIndexPath:(NSIndexPath *)ip {
  if (ip.section != 0 || ip.row == 0) return nil;
  NSDictionary *i = _certs[ip.row - 1];
  UIContextualAction *del = [UIContextualAction contextualActionWithStyle:UIContextualActionStyleDestructive title:@"Delete" handler:^(UIContextualAction *a, UIView *v, void (^done)(BOOL)) {
    NSUInteger n = 0; for (NSString *k in app_map()) if ([app_map()[k] isEqual:i[@"id"]]) n++;
    UIAlertController *al = [UIAlertController alertControllerWithTitle:[NSString stringWithFormat:@"Delete \"%@\"?", i[@"name"]]
      message:n ? @"Apps installed with it keep working until it expires, but Snowstore can't refresh them without it." : nil preferredStyle:UIAlertControllerStyleAlert];
    [al addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:^(id x) { done(NO); }]];
    [al addAction:[UIAlertAction actionWithTitle:@"Delete" style:UIAlertActionStyleDestructive handler:^(id x) { cert_delete(i[@"id"]); [self reload]; done(YES); }]];
    [self presentViewController:al animated:YES completion:nil];
  }];
  return [UISwipeActionsConfiguration configurationWithActions:@[del]];
}
@end

// ---------- Settings → Apple ID section: "Certificates" row ----------
static NSInteger (*orig_rows)(id, SEL, UITableView *, NSInteger);
static id (*orig_cellfor)(id, SEL, UITableView *, NSIndexPath *);
static void (*orig_select)(id, SEL, UITableView *, NSIndexPath *);
static NSString *(*orig_header)(id, SEL, UITableView *, NSInteger);
static BOOL is_my_sec(id self, NSInteger s) {   // section 0 is "Apple ID" in every Snowstore build so far
  if (s != 0 || !orig_header) return NO;
  NSString *h = orig_header(self, @selector(tableView:titleForHeaderInSection:), nil, 0);
  return [h isKindOfClass:NSString.class] && [h isEqualToString:@"Apple ID"];
}
static NSInteger h_rows(id self, SEL _c, UITableView *t, NSInteger s) { return orig_rows(self, _c, t, s) + (is_my_sec(self, s) ? 1 : 0); }
static id h_cellfor(id self, SEL _c, UITableView *t, NSIndexPath *ip) {
  if (!is_my_sec(self, ip.section) || ip.row < orig_rows(self, @selector(tableView:numberOfRowsInSection:), t, ip.section)) return orig_cellfor(self, _c, t, ip);
  UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
  c.textLabel.text = @"Certificates (.p12)"; NSString *a = active_id();
  c.detailTextLabel.text = a ? cert_info(a)[@"name"] : @"Apple ID"; c.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
  c.imageView.image = [UIImage systemImageNamed:@"checkmark.seal.fill"]; c.imageView.tintColor = UIColor.systemTealColor;
  return c;
}
static void h_select(id self, SEL _c, UITableView *t, NSIndexPath *ip) {
  if (!is_my_sec(self, ip.section) || ip.row < orig_rows(self, @selector(tableView:numberOfRowsInSection:), t, ip.section)) { orig_select(self, _c, t, ip); return; }
  [t deselectRowAtIndexPath:ip animated:YES];
  [((UIViewController *)self).navigationController pushViewController:[BSCertsVC new] animated:YES];
}

// Files picker / share sheet: .p12, .mobileprovision, or a zip of them goes to the importer instead of the app installer
static void (*orig_installIPA)(id, SEL, NSURL *);
static BOOL is_cert_file(NSURL *url) {
  NSString *ext = url.pathExtension.lowercaseString;
  if ([ext isEqual:@"p12"] || [ext isEqual:@"pfx"] || [ext isEqual:@"mobileprovision"]) return YES;
  if (![ext isEqual:@"zip"] || !url.isFileURL) return NO;
  BOOL sec = [url startAccessingSecurityScopedResource];
  NSString *tmp = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString]; bscert_zip z; char err[128];
  int r = bscert_zip_scan(url.fileSystemRepresentation, tmp.fileSystemRepresentation, &z, err, sizeof err);
  if (sec) [url stopAccessingSecurityScopedResource];
  [NSFileManager.defaultManager removeItemAtPath:tmp error:nil];
  return !r && !z.is_app && z.n_p12 > 0;
}
static void h_installIPA(id self, SEL _c, NSURL *url) {
  if (is_cert_file(url)) { [BSCertImporter importURLs:@[url] from:nil done:nil]; return; }
  orig_installIPA(self, _c, url);
}
static BOOL (*orig_open)(id, SEL, UIApplication *, NSURL *, NSDictionary *);
static BOOL h_open(id self, SEL _c, UIApplication *app, NSURL *url, NSDictionary *o) {
  if (is_cert_file(url)) { [BSCertImporter importURLs:@[url] from:nil done:nil]; return YES; }
  return orig_open(self, _c, app, url, o);
}

static BOOL hook(Class c, const char *sel, IMP imp, void *orig) {
  Method m = c ? class_getInstanceMethod(c, sel_registerName(sel)) : NULL;
  if (!m) { clog_("Certificates: %s not found, hook skipped", sel); return NO; }
  IMP old = method_setImplementation(m, imp); if (orig) *(IMP *)orig = old; return YES;
}
__attribute__((constructor)) static void bs_certs_init(void) {
  m_install = dlsym(RTLD_MAIN_ONLY, "sl_device_install"); m_connect = dlsym(RTLD_MAIN_ONLY, "sl_device_connect");
  m_close = dlsym(RTLD_MAIN_ONLY, "sl_device_close"); m_err = dlsym(RTLD_MAIN_ONLY, "sl_err"); m_log = dlsym(RTLD_MAIN_ONLY, "sl_log");
  sl_set_log(fwd_log, NULL);
  g_pending = [NSMutableDictionary dictionary];
  dispatch_async(dispatch_get_main_queue(), ^{   // after BSStrip / BSNoVPN / BSZipIPA: wrap their hooks, don't replace them
    Class st = objc_getClass("BSStore"), vc = objc_getClass("BSSettingsVC");
    if (!m_install) { clog_("Certificates: Snowstore's installer isn't exported; imported certificates are off"); g_layout_bad = 1; }
    // all four or none: deferring sign-in is only safe when installSource can finish it
    if (st && class_getInstanceMethod(st, sel_registerName("installSource:cache:forced:ctx:app:")) && class_getInstanceMethod(st, sel_registerName("login:as:")) &&
        class_getInstanceMethod(st, sel_registerName("cleanup:")) && class_getInstanceMethod(st, sel_registerName("connect:"))) {
      hook(st, "installSource:cache:forced:ctx:app:", (IMP)h_src, &orig_src);
      hook(st, "login:as:", (IMP)h_login, &orig_login);
      hook(st, "cleanup:", (IMP)h_cleanup, &orig_cleanup);
      hook(st, "connect:", (IMP)h_connect, &orig_connect);
    } else { clog_("Certificates: BSStore methods missing; signing with imported certificates is off"); g_layout_bad = 1; }
    hook(st, "installIPA:", (IMP)h_installIPA, &orig_installIPA);
    hook(objc_getClass("BSAppDelegate"), "application:openURL:options:", (IMP)h_open, &orig_open);
    if (vc) {
      Method hm = class_getInstanceMethod(vc, @selector(tableView:titleForHeaderInSection:));
      orig_header = hm ? (void *)method_getImplementation(hm) : NULL;
      if (hook(vc, "tableView:numberOfRowsInSection:", (IMP)h_rows, &orig_rows)) {
        hook(vc, "tableView:cellForRowAtIndexPath:", (IMP)h_cellfor, &orig_cellfor);
        hook(vc, "tableView:didSelectRowAtIndexPath:", (IMP)h_select, &orig_select);
      }
    }
  });
}
