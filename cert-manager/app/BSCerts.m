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
static BOOL hook(Class c, const char *sel, IMP imp, void *orig);
static NSString *self_cert(void);   // 2.31
static void say(UIViewController *vc, NSString *title, NSString *msg);
static __thread int g_cert_job;   // this job's install was signed with a certificate (set per installSource call)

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
static void post_changed(void) {   // Apps tab redraws its slot meter (BSAppsVC listens for BSChanged)
  dispatch_async(dispatch_get_main_queue(), ^{ [NSNotificationCenter.defaultCenter postNotificationName:@"BSChanged" object:nil]; });
}
static void set_active(NSString *cid) { [NSUserDefaults.standardUserDefaults setObject:cid forKey:ACTIVE_KEY]; post_changed(); }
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
  post_changed();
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
  g_cert_job = 0;   // a new job starts with connect:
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


// ---------- 2.29: say what a file that isn't an IPA really is ----------
// nil = fine (or can't tell); otherwise a sentence for the user. Reads only the first 4 KB and the last 66 KB.
static NSString *sniff_file(NSString *path) {
  BOOL dir = NO; NSFileManager *fm = NSFileManager.defaultManager;
  if (![fm fileExistsAtPath:path isDirectory:&dir]) return @"the file is gone (it was removed before Snowstore could read it). Try again";
  if (dir) return nil;
  FILE *f = fopen(path.fileSystemRepresentation, "rb");
  if (!f) return [NSString stringWithFormat:@"Snowstore couldn't open the file (%s)", strerror(errno)];
  uint8_t head[4096]; size_t hn = fread(head, 1, sizeof head, f);
  fseeko(f, 0, SEEK_END); long long size = ftello(f);
  size_t tn = size < 66 * 1024 ? (size_t)(size > 0 ? size : 0) : 66 * 1024; uint8_t *tail = malloc(tn ? tn : 1);
  fseeko(f, size - (off_t)tn, SEEK_SET); tn = fread(tail, 1, tn, f); fclose(f);
  char why[512]; int bad = bscert_sniff_ipa(head, hn, tail, tn, size, why, sizeof why); free(tail);
  return bad ? S(why) : nil;
}

// ---------- 2.27: a certificate install never replaces another app ----------
// Snowstore (and iOS) know apps by bundle ID: installing with an ID another app already has overwrites that app on the
// phone, and Snowstore then drops the old entry (installIPA dedupe / "isn't on this iPhone anymore"). So a new app always
// gets an ID nothing else uses.
static NSArray *on_main(NSArray *(^b)(void)) { if (NSThread.isMainThread) return b(); __block NSArray *r; dispatch_sync(dispatch_get_main_queue(), ^{ r = b(); }); return r; }
static NSArray *store_user_apps(void) {
  return on_main(^NSArray *{ id s = store(); return [s respondsToSelector:sel_registerName("userApps")] ? [((id (*)(id, SEL))objc_msgSend)(s, sel_registerName("userApps")) copy] : @[]; });
}
static NSString *new_app_bid(id self, NSString *cacheDir, NSString *src, NSString *cache, const bscert_profile *pr, NSString **out) {
  NSFileManager *fm = NSFileManager.defaultManager; BOOL isDir = NO; char appdir[4096] = "", obid[512] = "", nm[256] = "", ver[64] = "";
  if (!src.length || ![fm fileExistsAtPath:src isDirectory:&isDir]) return @"This app's files are missing. Add it again.";
  if (isDir) snprintf(appdir, sizeof appdir, "%s", src.fileSystemRepresentation);
  else {
    NSString *payload = [cache stringByAppendingPathComponent:@"Payload"];
    for (NSString *f in [fm contentsOfDirectoryAtPath:payload error:nil]) if ([f.pathExtension isEqual:@"app"]) snprintf(appdir, sizeof appdir, "%s", [payload stringByAppendingPathComponent:f].fileSystemRepresentation);
    if (!appdir[0]) {   // unpack now (the signer sees Payload/ and skips its own unpack)
      [fm createDirectoryAtPath:cache withIntermediateDirectories:YES attributes:nil error:nil];
      if (sl_ipa_extract(src.fileSystemRepresentation, cache.fileSystemRepresentation, appdir, sizeof appdir)) {
        NSString *e = S(sl_err()), *why = sniff_file(src);
        clog_("Certificates: couldn't unpack %s: %s%s%s", src.UTF8String, e.UTF8String, why ? " / " : "", why ? why.UTF8String : "");
        return why ? [NSString stringWithFormat:@"Couldn't install this app: %@.", why] : [NSString stringWithFormat:@"Couldn't unpack the app: %@", e];
      }
    }
  }
  if (sl_ipa_info(appdir, obid, sizeof obid, nm, sizeof nm, ver, sizeof ver)) return [NSString stringWithFormat:@"Couldn't read the app: %s", sl_err()];
  NSMutableArray *taken = [NSMutableArray arrayWithObject:NSBundle.mainBundle.bundleIdentifier ?: @""]; NSMutableDictionary *names = [NSMutableDictionary dictionary];
  for (id a in store_user_apps()) {
    NSString *b = [a valueForKey:@"bundleID"], *d = [a valueForKey:@"cacheDir"];
    if (b.length && ![d isEqual:cacheDir]) { [taken addObject:b]; names[b] = [a valueForKey:@"name"] ?: b; }
  }
  id st = store(); NSArray *parked = [st respondsToSelector:sel_registerName("parkedApps")] ? ((id (*)(id, SEL))objc_msgSend)(st, sel_registerName("parkedApps")) : @[];
  for (NSDictionary *p in parked) if ([p[@"bundleID"] length] && ![p[@"cacheDir"] isEqual:cacheDir]) { [taken addObject:p[@"bundleID"]]; names[p[@"bundleID"]] = p[@"name"] ?: p[@"bundleID"]; }
  const char **t = calloc(taken.count, sizeof *t); for (NSUInteger i = 0; i < taken.count; i++) t[i] = [taken[i] UTF8String];
  char bid[600]; int r = bscert_pick_bundle_id(pr->app_id, pr->team, obid, t, (int)taken.count, bid, sizeof bid); free(t);
  if (r) return @"Couldn't find a free bundle ID for this app.";
  if (!pr->wildcard) clog_("Certificates: profile App ID is %s (single ID); %s installs as %s with the profile's entitlements unchanged", pr->app_id, obid, bid);
  if (strstr(bid, ".copy")) clog_("Certificates: %s is already used by another app, so this one installs as %s (nothing gets replaced)", obid, bid);
  *out = S(bid); return nil;
}
// ---------- 2.33: certificate installs on cellular (Experimental) ----------
// On cellular with "Cellular installs (Experimental)" on, -[BSStore connect:] doesn't connect: it sets ctx.deferred and
// returns. The Apple ID path (installSource) then signs while data is on, asks to turn Cellular Data off (the phone only
// accepts the pairing connection on cellular when data is off), connects, installs, and turns data back on
// (finishCellular:); in a batch (Refresh All) it keeps data off for the next app, and cleanup: turns it back on.
// Certificate installs do the same: sign + pack with dev NULL (leaves <cache>/install.ipa), then data off, connect, install.
static BOOL cell_pending(bs_ctx *c) { return c->deferred && !c->connected; }
static BOOL cell_shortcut(id st) {
  NSString *s = [st respondsToSelector:sel_registerName("cellOnShortcut")] ? ((id (*)(id, SEL))objc_msgSend)(st, sel_registerName("cellOnShortcut")) : nil;
  return s.length > 0;
}
static void cell_guide(id st) {
  if (cell_shortcut(st)) return;
  id ui = [st respondsToSelector:sel_registerName("ui")] ? ((id (*)(id, SEL))objc_msgSend)(st, sel_registerName("ui")) : nil;
  if (ui && [ui respondsToSelector:sel_registerName("storeGuide:text:")])
    dispatch_async(dispatch_get_main_queue(), ^{ ((void (*)(id, SEL, id, id))objc_msgSend)(ui, sel_registerName("storeGuide:text:"), @"Installed ✓", @"You can turn Cellular Data back on now."); });
}
// install.ipa is signed already. selfReplace: this install replaces the running Snowstore (iOS closes it), so remember that
// data was turned off; the next launch asks to turn it back on (BSStore checkCellularDataPending).
static NSString *cell_install(id st, bs_ctx *c, NSString *packed, BOOL selfReplace, BOOL *finished) {
  SEL off = sel_registerName("cellularDataOff"), fin = sel_registerName("finishCellular:"), setSelf = sel_registerName("setSelfInstalling:");
  if (![st respondsToSelector:off] || ![st respondsToSelector:fin])
    return @"This Snowstore build can't install on cellular. Connect to Wi-Fi and try again.";
  *finished = NO;
  clog_("Certificates: cellular install (Experimental): signed; turning cellular data off to install");
  NSString *e = nil;
  if (!c->dataOff) {
    BOOL wasSelf = selfReplace && [st respondsToSelector:setSelf] && ((BOOL (*)(id, SEL))objc_msgSend)(st, sel_registerName("selfInstalling"));
    if (selfReplace && [st respondsToSelector:setSelf]) ((void (*)(id, SEL, BOOL))objc_msgSend)(st, setSelf, YES);
    e = ((id (*)(id, SEL))objc_msgSend)(st, off);
    if (selfReplace && [st respondsToSelector:setSelf]) ((void (*)(id, SEL, BOOL))objc_msgSend)(st, setSelf, wasSelf);
    if (!e) c->dataOff = 1;
  }
  for (int t = 0; !e; t++) {
    if (!c->connected) {
      ((void (*)(id, SEL, id, float))objc_msgSend)(st, sel_registerName("status:progress:"), @"Connecting to this iPhone", 0.6f);
      if (m_connect && m_connect(&c->dev)) { e = S(m_err ? m_err() : NULL); break; }
      c->connected = 1;
    }
    if (!m_install(&c->dev, packed.fileSystemRepresentation, prog_cb, (__bridge void *)st)) break;
    e = S(m_err ? m_err() : NULL);
    if (t >= 3 || !dropped(e)) break;
    clog_("Connection hiccup (%s) — reconnecting and retrying (%d/3)", e.UTF8String, t + 1);
    if (m_close) m_close(&c->dev); c->connected = 0; usleep(800000); e = nil;
  }
  unlink(packed.fileSystemRepresentation);
  if (c->batch && !e) return nil;   // Refresh All: data stays off for the next app; refreshAll finishes up
  ((void (*)(id, SEL, bs_ctx *))objc_msgSend)(st, fin, c);
  *finished = YES;
  if (e) return cell_shortcut(st) ? e : [e stringByAppendingString:@"\n\nTurn Cellular Data back on in Control Center."];
  return nil;
}

static NSString *cert_install(id self, NSString *cid, NSString *src, NSString *cacheDir, NSString *forced, bs_ctx *c, id app) {
  BOOL cell = cell_pending(c);   // 2.33: cellular with Cellular installs (Experimental): sign now, install with data off
  NSDictionary *info = cert_info(cid);
  if (!info) return @"The certificate this app was installed with was deleted from Snowstore. Import it again, or delete the app and add it again.";
  BOOL usable; NSString *st = cert_status(info, &usable);
  if (!usable) return [NSString stringWithFormat:@"Can't sign with \"%@\": %@.", info[@"name"], st];
  sl_identity ident; NSData *prof; NSString *e = cert_identity(cid, &ident, &prof); if (e) return e;
  bscert_profile pr; char err[256]; bscert_profile_parse(prof.bytes, prof.length, &pr, err, sizeof err);
  NSString *cache = ((id (*)(id, SEL, id))objc_msgSend)(self, sel_registerName("cachePath:"), cacheDir);
  if (!forced.length && !src.length && app) forced = [app valueForKey:@"bundleID"];   // bring back a parked app: same ID as before
  if (forced.length) {   // refresh / re-sign: keeps the app's own bundle ID
    if (pr.wildcard && !bscert_appid_matches(pr.app_id, forced.UTF8String)) { free(ident.cert_der); free(ident.key_pem); return [NSString stringWithFormat:@"This certificate's profile (%s) doesn't cover %@.", pr.app_id, forced]; }
  } else if (src.length) {   // new app: a bundle ID no other app uses, so iOS never replaces one
    NSString *pe = new_app_bid(self, cacheDir, src, cache, &pr, &forced);
    if (pe) { free(ident.cert_der); free(ident.key_pem); return pe; }
  }
  bscert_signer s = {&ident, prof.bytes, prof.length, pr.team, pr.team_name};
  clog_("Signing with certificate %s (team %s)", [info[@"name"] UTF8String], pr.team);
  char obid[600], name[256], ver[64]; int64_t exp = 0; int r;
  for (int t = 0; ; t++) {
    r = bscert_install_cached(&s, cell ? NULL : &c->dev, src.fileSystemRepresentation, cache.fileSystemRepresentation, forced.UTF8String, prog_cb, (__bridge void *)self,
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
  BOOL cellDone = NO;
  if (!r && cell) {
    e = cell_install(self, c, [cache stringByAppendingPathComponent:@"install.ipa"], [cacheDir isEqual:@"_self"], &cellDone);
    r = e ? -1 : 0;
  }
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
  if (cellDone) cell_guide(self);
  return nil;
}

// ---------- 2.26: no 3-app limit with a certificate; certificate apps don't use Apple ID slots ----------
static BOOL is_cert_app(id app) {
  NSString *dir = [app respondsToSelector:sel_registerName("cacheDir")] ? ((id (*)(id, SEL))objc_msgSend)(app, sel_registerName("cacheDir")) : nil;
  return dir.length && cert_info(app_map()[dir]) != nil;
}
// Apps Snowstore installed that are on the phone, signed either way (parked / missing ones live in parkedApps, not here).
static NSUInteger installed_count(void) {
  NSUInteger n = 0; for (id a in store_user_apps()) if (![[a valueForKey:@"bundleID"] isEqual:NSBundle.mainBundle.bundleIdentifier]) n++; return n;
}
static NSUInteger cert_app_count(void) {
  NSUInteger n = 0; for (id a in ((id (*)(id, SEL))objc_msgSend)(store(), sel_registerName("apps"))) if (is_cert_app(a)) n++; return n;
}
#define METER_TAG 0xB5CE
static void collect(UIView *v, NSMutableArray *labels, NSMutableArray *bars) {
  if ([v isKindOfClass:UILabel.class]) { NSString *t = ((UILabel *)v).text ?: @""; if (v.tag == METER_TAG || [t containsString:@"of 3 slots"] || [t isEqualToString:@"Full"]) [labels addObject:v]; }
  if ([v isKindOfClass:UIStackView.class]) {   // the 3 segment bars: a stack of exactly 3 plain views
    NSArray *s = ((UIStackView *)v).arrangedSubviews; BOOL plain = s.count == 3;
    for (UIView *x in s) if (x.class != UIView.class || x.subviews.count) plain = NO;
    if (plain) [bars addObject:v];
  }
  for (UIView *x in v.subviews) collect(x, labels, bars);
}
// Rewrites the slot meter (Benstore's SlotCard or BSHome's hero card) after it's built.
static void fix_meter(UIView *root) {
  if (!root) return;
  NSMutableArray *labels = [NSMutableArray array], *bars = [NSMutableArray array]; collect(root, labels, bars);
  if (!labels.count) return;
  id s = store(); BOOL inf = active_id() != nil;
  NSInteger used = (NSInteger)[((id (*)(id, SEL))objc_msgSend)(s, sel_registerName("apps")) count] +
                   (NSInteger)[((id (*)(id, SEL))objc_msgSend)(s, sel_registerName("otherAppsOnMainID")) count] - (NSInteger)cert_app_count();
  if (used < 0) used = 0;
  for (UILabel *l in labels) {
    NSDictionary *a1 = l.attributedText.length ? [l.attributedText attributesAtIndex:0 effectiveRange:NULL] : @{};
    NSDictionary *a2 = l.attributedText.length ? [l.attributedText attributesAtIndex:l.attributedText.length - 1 effectiveRange:NULL] : @{};
    l.tag = METER_TAG;
    NSMutableAttributedString *t = [[NSMutableAttributedString alloc] initWithString:[NSString stringWithFormat:@"%ld", (long)MIN(inf ? (NSInteger)installed_count() : used, 999)] attributes:a1];
    [t appendAttributedString:[[NSAttributedString alloc] initWithString:inf ? @"/∞ apps" : @" of 3 slots" attributes:a2]];   // certificate: "3/∞ apps" = every app Snowstore installed that's on the phone
    if (!inf && used >= 3) t = [[NSMutableAttributedString alloc] initWithString:@"Full" attributes:a1];
    l.attributedText = t;
  }
  for (UIStackView *b in bars) {
    b.hidden = inf; if (inf) continue;
    UIColor *on = nil, *off = nil; NSArray *segs = b.arrangedSubviews; NSInteger was = MIN(used + (NSInteger)cert_app_count(), 3);   // what the original meter filled
    for (NSInteger i = 0; i < (NSInteger)segs.count; i++) { if (i < was) on = on ?: ((UIView *)segs[i]).backgroundColor; else off = off ?: ((UIView *)segs[i]).backgroundColor; }
    on = on ?: [UIColor colorWithRed:1.0 green:0.58 blue:0.16 alpha:1]; off = off ?: UIColor.tertiarySystemFillColor;
    for (NSUInteger i = 0; i < segs.count; i++) ((UIView *)segs[i]).backgroundColor = (NSInteger)i < used ? on : off;
  }
}
static void (*orig_setup_card)(id, SEL);
static void h_setup_card(UITableViewController *self, SEL _c) { orig_setup_card(self, _c); fix_meter(self.tableView.tableHeaderView); }

// Certificate apps: the life bar/ring runs over a year, not 7 days (text already comes from the real expiry date).
static double (*orig_life)(id, SEL);
static double h_life(id self, SEL _c) {
  if (!is_cert_app(self)) return orig_life(self, _c);
  NSDate *e = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("expiry")); if (!e) return 0;
  return MAX(0, MIN(1, [e timeIntervalSinceNow] / (365 * 86400.0)));
}
// Refresh All (manual or background): certificate apps aren't re-signed until they're within 30 days of expiry,
// and never with the Apple ID. Refreshing one app by hand still re-signs it with its certificate.
static NSString *(*orig_refresh_one)(id, SEL, id, bs_ctx *);
static NSString *h_refresh_one(id self, SEL _c, id app, bs_ctx *c) {
  if (!g_layout_bad && c->batch && is_cert_app(app)) {
    NSDate *e = ((id (*)(id, SEL))objc_msgSend)(app, sel_registerName("expiry"));
    if (e && [e timeIntervalSinceNow] > 30 * 86400) return nil;
  }
  return orig_refresh_one(self, _c, app, c);
}
// The 3-app limit and its park/remove picker are a free Apple ID thing: never for an install signed with a certificate.
static NSString *(*orig_make_room)(id, SEL, NSString *, bs_ctx *, NSString *, id, NSString **);
// Apple ID mode: the "Out of room" picker doesn't offer certificate apps (they don't use Apple ID slots, so parking one frees nothing).
static __thread __unsafe_unretained NSArray *g_room_apps;   // Benstore's userApps, in the order makeRoom lists them
static NSInteger (*orig_choose)(id, SEL, NSString *, NSString *, NSArray *);
static NSInteger h_choose(id self, SEL _c, NSString *title, NSString *msg, NSArray *names) {
  NSArray *apps = g_room_apps;
  if (g_cert_job && [title isEqual:@"Out of room"]) return -1;   // belt and braces: never for a certificate install
  if (!apps || ![title isEqual:@"Out of room"]) return orig_choose(self, _c, title, msg, names);
  NSMutableArray *idx = [NSMutableArray array], *shown = [NSMutableArray array];
  for (NSUInteger i = 0; i < names.count; i++) { if (i < apps.count && is_cert_app(apps[i])) continue; [idx addObject:@(i)]; [shown addObject:names[i]]; }
  if (shown.count == names.count) return orig_choose(self, _c, title, msg, names);
  clog_("Out of room: not offering %lu app(s) signed with a certificate (they don't use Apple ID slots)", (unsigned long)(names.count - shown.count));
  if (!shown.count) return -1;
  NSInteger p = orig_choose(self, _c, title, msg, shown);
  return (p < 0 || p >= (NSInteger)shown.count) ? -1 : [idx[p] integerValue];
}
static NSString *h_make_room(id self, SEL _c, NSString *err, bs_ctx *c, NSString *bid, id retry, NSString **backup) {
  if (g_cert_job) { clog_("Certificates: no 3-app limit for this install, nothing parked or removed"); return err; }
  static BOOL hooked;
  if (!hooked) { id ui = [self respondsToSelector:sel_registerName("ui")] ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("ui")) : nil;
    if (ui) hooked = hook(object_getClass(ui), "storeChooseApp:message:options:", (IMP)h_choose, &orig_choose); }
  NSArray *apps = store_user_apps(); g_room_apps = apps;
  NSString *r = orig_make_room(self, _c, err, c, bid, retry, backup);
  g_room_apps = nil; (void)apps; return r;
}
static NSString *h_src(id self, SEL _c, NSString *src, NSString *cacheDir, NSString *bid, bs_ctx *c, id app) {
  NSString *cid = nil;
  if (!g_layout_bad && cacheDir.length && [cacheDir isEqual:@"_self"]) { cid = self_cert(); if (cid) bid = NSBundle.mainBundle.bundleIdentifier; }   // 2.31: a certificate-signed Snowstore updates itself with that certificate, as itself
  else if (!g_layout_bad && cacheDir.length) {   // otherwise Snowstore itself uses the Apple ID
    cid = app_map()[cacheDir];
    if (!cid && src.length) cid = active_id();   // a new app while a certificate is selected
  }
  g_cert_job = cid != nil;
  if (cid) return cert_install(self, cid, src, cacheDir, bid, c, app);
  if (g_layout_bad && src.length && cacheDir.length && ![cacheDir isEqual:@"_self"] && active_id())   // never fall back to the Apple ID (and its 3-app limit) behind your back
    return @"A certificate is selected, but this Snowstore build can't sign with it (Settings → Logs has details). Nothing was installed or removed. Pick Apple ID under Certificates to install with your Apple ID instead.";
  NSString *pending; @synchronized (g_pending) { pending = g_pending[@((uintptr_t)c)]; [g_pending removeObjectForKey:@((uintptr_t)c)]; }
  if (pending) { NSString *le = orig_login(self, sel_registerName("login:as:"), c, pending.length ? pending : nil); if (le) return le; }
  return orig_src(self, _c, src, cacheDir, bid, c, app);
}


// ---------- 2.31/2.32: Snowstore on a certificate ----------
// "Move Snowstore to this cert" (2.32, one tap): when Snowstore runs signed by another team (the Apple ID), iOS won't let the
// certificate's team replace it in place, and an app can't delete itself. So Snowstore packs its own data (the Benstore data
// folder: pairing, settings files, app list and app caches, imported certificates; its NSUserDefaults; its Keychain items,
// e.g. certificate and Apple ID passwords) into BSMigrate/ inside a certificate-signed copy (com.mymculture.benstore.<TEAM>),
// installs that copy and opens it. On the copy's first launch import_migration() restores everything before Snowstore loads,
// and then the copy uninstalls the old Snowstore (only that bundle ID, only if it's a Snowstore) over the pairing connection.
// Same team: re-signed in place (2.31). A certificate-signed Snowstore updates itself with the certificate, and re-signs
// itself automatically when its profile is about to expire or the certificate has a newer profile.
static void (*m_self_install)(int, void (*)(void));
static int (*m_uninstall)(sl_device *, const char *);
static int (*m_list)(sl_device *, void **);
static uint32_t (*m_asize)(void *);
static void *(*m_aitem)(void *, uint32_t);
static const char *(*m_dstr)(void *, const char *);
static void (*m_pfree)(void *);
#define MIG_DONE_KEY @"BSMigratedID"       // id of the migration this copy imported
#define MIG_FROM_KEY @"BSMigrateRemoveOld" // old Snowstore's bundle ID, still to uninstall
static void self_handoff(void) {
  dispatch_async(dispatch_get_main_queue(), ^{ clog_("Certificates: closing Snowstore so iOS can finish replacing it"); });
  [NSUserDefaults.standardUserDefaults synchronize]; usleep(1500000); exit(0);
}
static BOOL running_profile(bscert_profile *pr) {
  NSData *p = [NSData dataWithContentsOfFile:[NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"embedded.mobileprovision"]];
  char err[128]; return p.length && !bscert_profile_parse(p.bytes, p.length, pr, err, sizeof err);
}
static NSString *running_team(void) { bscert_profile pr; return running_profile(&pr) ? S(pr.team) : nil; }
// The imported certificate whose team signed the running Snowstore (nil = Apple ID or unknown).
static NSString *self_cert(void) {
  NSString *t = running_team(); if (!t.length) return nil;
  for (NSDictionary *i in all_certs()) if ([i[@"team"] isEqual:t]) return i[@"id"];
  return nil;
}
// The certificate to move to: the selected one if usable, else the first usable one. nil if Snowstore already runs on one.
static NSDictionary *move_target(void) {
  if (g_layout_bad || self_cert()) return nil;
  NSString *a = active_id(); BOOL u;
  if (a) { NSDictionary *i = cert_info(a); cert_status(i, &u); if (u) return i; }
  for (NSDictionary *i in all_certs()) { cert_status(i, &u); if (u) return i; }
  return nil;
}
static NSString *side_bid(NSString *team) { return [@"com.mymculture.benstore." stringByAppendingString:team ?: @""]; }
static NSString *data_dir(void) {   // BSStore.docs, without BSStore (the import runs before it exists)
  NSString *lib = NSSearchPathForDirectoriesInDomains(NSLibraryDirectory, NSUserDomainMask, YES).firstObject;
  return [lib stringByAppendingPathComponent:@"Application Support/Benstore"];
}

// Packs everything the copy needs into dir/: migrate.plist (defaults, Keychain items, ids), core.zip, caches.zip.
static NSString *build_migration(NSString *dir) {
  NSFileManager *fm = NSFileManager.defaultManager; [fm removeItemAtPath:dir error:nil];
  [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
  NSString *docs = ((id (*)(id, SEL))objc_msgSend)(store(), sel_registerName("docs")) ?: data_dir();
  long long b0 = 0, b1 = 0;
  if (bscert_zip_tree(docs.fileSystemRepresentation, [dir stringByAppendingPathComponent:@"core.zip"].fileSystemRepresentation, 0, &b0)) return @"Couldn't pack Snowstore's data (core).";
  if (bscert_zip_tree(docs.fileSystemRepresentation, [dir stringByAppendingPathComponent:@"caches.zip"].fileSystemRepresentation, 1, &b1)) return @"Couldn't pack Snowstore's app files. Is the iPhone low on storage?";
  NSMutableArray *kc = [NSMutableArray array]; CFTypeRef res = NULL;
  NSDictionary *q = @{(id)kSecClass: (id)kSecClassGenericPassword, (id)kSecMatchLimit: (id)kSecMatchLimitAll, (id)kSecReturnAttributes: @YES, (id)kSecReturnData: @YES};
  if (SecItemCopyMatching((__bridge CFDictionaryRef)q, &res) == errSecSuccess && res) {
    for (NSDictionary *it in (__bridge NSArray *)res) {
      NSString *svc = it[(id)kSecAttrService], *acc = it[(id)kSecAttrAccount]; NSData *d = it[(id)kSecValueData];
      if ([svc isKindOfClass:NSString.class] && [acc isKindOfClass:NSString.class] && [d isKindOfClass:NSData.class]) [kc addObject:@{@"service": svc, @"account": acc, @"data": d}];
    }
  }
  if (res) CFRelease(res);
  NSDictionary *defs = [NSUserDefaults.standardUserDefaults persistentDomainForName:NSBundle.mainBundle.bundleIdentifier] ?: @{};
  NSMutableDictionary *clean = [NSMutableDictionary dictionary];
  for (NSString *k in defs) if ([NSPropertyListSerialization propertyList:defs[k] isValidForFormat:NSPropertyListBinaryFormat_v1_0]) clean[k] = defs[k];
  NSDictionary *m = @{@"id": NSUUID.UUID.UUIDString, @"from": NSBundle.mainBundle.bundleIdentifier ?: @"", @"fromTeam": running_team() ?: @"",
                      @"made": NSDate.date, @"defaults": clean, @"keychain": kc};
  NSData *pl = [NSPropertyListSerialization dataWithPropertyList:m format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
  if (![pl writeToFile:[dir stringByAppendingPathComponent:@"migrate.plist"] atomically:YES]) return @"Couldn't save the move data.";
  clog_("Certificates: packed Snowstore's data for the move: %.1f MB settings/pairing/certificates, %.1f MB app files, %lu Keychain items, %lu settings",
        b0 / 1e6, b1 / 1e6, (unsigned long)kc.count, (unsigned long)clean.count);
  return nil;
}

// Copy's first launch (constructor, before BSStore loads its data): restore the moved data. App caches unpack in the background.
static void import_migration(void) {
  NSString *mdir = [NSBundle.mainBundle.bundlePath stringByAppendingPathComponent:@"BSMigrate"];
  NSDictionary *m = [NSDictionary dictionaryWithContentsOfFile:[mdir stringByAppendingPathComponent:@"migrate.plist"]];
  NSUserDefaults *ud = NSUserDefaults.standardUserDefaults; NSString *me = NSBundle.mainBundle.bundleIdentifier;
  if (![m[@"id"] isKindOfClass:NSString.class] || [[ud stringForKey:MIG_DONE_KEY] isEqual:m[@"id"]] || [m[@"from"] isEqual:me]) return;
  NSString *docs = data_dir();
  if (bscert_unzip_tree([mdir stringByAppendingPathComponent:@"core.zip"].fileSystemRepresentation, docs.fileSystemRepresentation)) { NSLog(@"[Snowstore] move: core data didn't unpack"); return; }
  NSDictionary *defs = m[@"defaults"]; for (NSString *k in defs) [ud setObject:defs[k] forKey:k];
  for (NSDictionary *it in m[@"keychain"]) {
    NSDictionary *k = @{(id)kSecClass: (id)kSecClassGenericPassword, (id)kSecAttrService: it[@"service"], (id)kSecAttrAccount: it[@"account"]};
    SecItemDelete((__bridge CFDictionaryRef)k);
    NSMutableDictionary *a = [k mutableCopy]; a[(id)kSecValueData] = it[@"data"]; a[(id)kSecAttrAccessible] = (id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
    SecItemAdd((__bridge CFDictionaryRef)a, NULL);
  }
  NSString *ap = [docs stringByAppendingPathComponent:@"account.plist"];   // Snowstore's own updates/refreshes: this copy's ID, not the old one
  NSMutableDictionary *acct = [[NSDictionary dictionaryWithContentsOfFile:ap] mutableCopy];
  if (acct) { acct[@"BenstoreBundleID"] = me; [acct writeToFile:ap atomically:YES]; }
  [ud setObject:m[@"id"] forKey:MIG_DONE_KEY];
  if ([m[@"from"] length] && ![m[@"from"] isEqual:me]) [ud setObject:m[@"from"] forKey:MIG_FROM_KEY];
  [ud synchronize];
  NSLog(@"[Snowstore] moved Snowstore's data from %@", m[@"from"]);
  NSString *cz = [mdir stringByAppendingPathComponent:@"caches.zip"];
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
    int r = bscert_unzip_tree(cz.fileSystemRepresentation, docs.fileSystemRepresentation);
    clog_("Certificates: moved app files %s", r ? "partly (some didn't unpack; refresh those apps from their IPA)" : "✓");
  });
}

// Is bid an installed Snowstore (executable "Benstore")? -1 = can't tell.
static int is_installed_snowstore(sl_device *dev, NSString *bid) {
  if (!m_list || !m_asize || !m_aitem || !m_dstr) return -1;
  void *arr = NULL; if (m_list(dev, &arr) || !arr) { if (arr && m_pfree) m_pfree(arr); return -1; }
  int found = 0;
  for (uint32_t i = 0; i < m_asize(arr); i++) {
    void *a = m_aitem(arr, i); const char *b = m_dstr(a, "CFBundleIdentifier"), *x = m_dstr(a, "CFBundleExecutable");
    if (b && x && !strcmp(b, bid.UTF8String) && !strcmp(x, "Benstore")) found = 1;
  }
  if (m_pfree) m_pfree(arr);
  return found;
}
// The copy, after the move: uninstall the old Snowstore. Only that bundle ID, only a Snowstore, never this app.
static void remove_old_snowstore(void) {
  NSString *from = [NSUserDefaults.standardUserDefaults stringForKey:MIG_FROM_KEY], *me = NSBundle.mainBundle.bundleIdentifier;
  if (!from.length) return;
  if ([from isEqual:me] || ![from hasPrefix:@"com.mymculture.benstore"]) { [NSUserDefaults.standardUserDefaults removeObjectForKey:MIG_FROM_KEY]; return; }
  id st = store(); if (!st || ((BOOL (*)(id, SEL))objc_msgSend)(st, sel_registerName("busy"))) return;
  ((void (*)(id, SEL, id, id))objc_msgSend)(st, sel_registerName("run:completion:"), ^NSString *(NSString **msg) {
    bs_ctx c; memset(&c, 0, sizeof c); NSString *e = ((id (*)(id, SEL, bs_ctx *))objc_msgSend)(st, sel_registerName("connect:"), &c);
    if (!e && cell_pending(&c)) {   // 2.33: cellular: data off, then connect (cleanup: turns data back on)
      e = [st respondsToSelector:sel_registerName("goLive:")] ? ((id (*)(id, SEL, bs_ctx *))objc_msgSend)(st, sel_registerName("goLive:"), &c) : @"cellular";
      if (!e && cell_pending(&c)) e = @"cellular";
      if (e) e = @"Moved to your certificate ✓ The old Snowstore will be removed next time Snowstore can reach this iPhone (Wi-Fi with the VPN on, or cellular with Cellular installs).";
    }
    if (!e) {
      int there = is_installed_snowstore(&c.dev, from);
      if (there == 1) {
        clog_("Certificates: removing the old Snowstore (%s)", from.UTF8String);
        if (!m_uninstall || m_uninstall(&c.dev, from.UTF8String)) e = [NSString stringWithFormat:@"Moved to your certificate ✓ but the old Snowstore couldn't be removed (%@). Delete it from the Home Screen.", S(m_err ? m_err() : NULL)];
      } else if (there < 0) e = @"Moved to your certificate ✓ Couldn't check for the old Snowstore; it will try again next launch.";
      if (!e || there == 1) [NSUserDefaults.standardUserDefaults removeObjectForKey:MIG_FROM_KEY];
    }
    ((void (*)(id, SEL, bs_ctx *))objc_msgSend)(st, sel_registerName("cleanup:"), &c);
    if (!e) *msg = @"Moved to your cert ✓ Your settings, pairing, apps and certificate came along, and the old Apple ID Snowstore was removed.";
    return e;
  }, ^(BOOL ok) {});
}

// Runs on BSStore's job queue. alongside: move to a certificate-signed copy; otherwise re-sign Snowstore in place.
static NSString *resign_self(id st, NSString *cid, BOOL alongside) {
  if (g_layout_bad) return @"This Snowstore build can't sign with imported certificates (Settings → Logs has details).";
  NSDictionary *info = cert_info(cid); if (!info) return @"That certificate isn't imported anymore.";
  BOOL usable; NSString *cs = cert_status(info, &usable); if (!usable) return [NSString stringWithFormat:@"Can't sign with \"%@\": %@.", info[@"name"], cs];
  sl_identity ident; NSData *prof; NSString *e = cert_identity(cid, &ident, &prof); if (e) return e;
  bscert_profile pr; char err[256]; bscert_profile_parse(prof.bytes, prof.length, &pr, err, sizeof err);
  NSString *me = NSBundle.mainBundle.bundleIdentifier, *bid = alongside ? side_bid(S(pr.team)) : me;
  NSString *out = nil, *mig = nil; bs_ctx c; memset(&c, 0, sizeof c);
  if ((e = ((id (*)(id, SEL, bs_ctx *))objc_msgSend)(st, sel_registerName("connect:"), &c))) out = e;
  if (!out && pr.wildcard && !bscert_appid_matches(pr.app_id, bid.UTF8String)) out = [NSString stringWithFormat:@"This certificate's profile (%s) doesn't cover %@.", pr.app_id, bid];
  if (!out && alongside) {
    ((void (*)(id, SEL, id, float))objc_msgSend)(st, sel_registerName("status:progress:"), @"Packing your settings, pairing, apps and certificate", 0.02f);
    mig = [NSTemporaryDirectory() stringByAppendingPathComponent:@"bscert-move"];
    if ((out = build_migration(mig))) { [NSFileManager.defaultManager removeItemAtPath:mig error:nil]; mig = nil; }
  }
  if (!out) {
    NSString *cache = [NSTemporaryDirectory() stringByAppendingPathComponent:alongside ? @"bscert-self-side" : @"bscert-self"];
    [NSFileManager.defaultManager removeItemAtPath:cache error:nil];
    BOOL cell = cell_pending(&c);
    bscert_signer s = {&ident, prof.bytes, prof.length, pr.team, pr.team_name};
    clog_("Certificates: %s Snowstore with %s (team %s) as %s", alongside ? "moving" : "re-signing", [info[@"name"] UTF8String], pr.team, bid.UTF8String);
    bscert_set_migrate_dir(mig.fileSystemRepresentation);
    if (!alongside && m_self_install) m_self_install(1, self_handoff);   // installing over the running app: close it so iOS can finish
    char obid[600], name[256], ver[64]; int64_t exp = 0; int r = -1;
    for (int t = 0; ; t++) {
      r = bscert_install_cached(&s, cell ? NULL : &c.dev, NSBundle.mainBundle.bundlePath.fileSystemRepresentation, cache.fileSystemRepresentation, bid.UTF8String, prog_cb, (__bridge void *)st,
                                obid, sizeof obid, name, sizeof name, ver, sizeof ver, &exp);
      if (!r) break;
      e = S(sl_err());
      if (t >= 3 || !dropped(e)) break;
      if (m_close) m_close(&c.dev); usleep(800000);
      if (!((BOOL (*)(id, SEL))objc_msgSend)(st, sel_registerName("waitForVPN"))) break;
      if (m_connect && m_connect(&c.dev)) break;
    }
    bscert_set_migrate_dir(NULL);
    if (!alongside && m_self_install) m_self_install(0, NULL);
    if (!r && cell) { BOOL fin = NO; e = cell_install(st, &c, [cache stringByAppendingPathComponent:@"install.ipa"], !alongside, &fin); r = e ? -1 : 0; }
    if (r) {
      if ([e containsString:@"MismatchedApplicationIdentifierEntitlement"])
        out = alongside ? [NSString stringWithFormat:@"An older copy of Snowstore (%@) is on this iPhone, signed by a different team. Delete that copy from the Home Screen, then try again.\n\n(%@)", bid, e]
                        : [NSString stringWithFormat:@"iOS won't replace Snowstore in place because it's signed by a different team. Use \"Move Snowstore to this cert\".\n\n(%@)", e];
      else if ([e containsString:@"ApplicationVerificationFailed"]) out = [NSString stringWithFormat:@"iOS rejected the signature. The certificate may be revoked, or this iPhone isn't in its profile.\n\n(%@)", e];
      else out = ((id (*)(id, SEL, id))objc_msgSend)(st, sel_registerName("onPhone:"), e);
    } else clog_("Certificates: Snowstore %s with the certificate as %s ✓", alongside ? "moved" : "re-signed", obid);
    [NSFileManager.defaultManager removeItemAtPath:cache error:nil];
    if (mig) [NSFileManager.defaultManager removeItemAtPath:mig error:nil];
  }
  ((void (*)(id, SEL, bs_ctx *))objc_msgSend)(st, sel_registerName("cleanup:"), &c);
  free(ident.cert_der); if (ident.key_pem) { memset(ident.key_pem, 0, strlen(ident.key_pem)); free(ident.key_pem); }
  return out;
}
static BOOL open_app(NSString *bid) {   // LSApplicationWorkspace (private); fine to fail
  Class ws = NSClassFromString(@"LSApplicationWorkspace"); SEL d = sel_registerName("defaultWorkspace"), o = sel_registerName("openApplicationWithBundleID:");
  id w = ws && [ws respondsToSelector:d] ? ((id (*)(id, SEL))objc_msgSend)(ws, d) : nil;
  return w && [w respondsToSelector:o] && ((BOOL (*)(id, SEL, id))objc_msgSend)(w, o, bid);
}
static void start_resign_self(NSString *cid, BOOL alongside) {
  id st = store(); if (!st) return;
  NSString *team = cert_info(cid)[@"team"];
  ((void (*)(id, SEL, id, id))objc_msgSend)(st, sel_registerName("run:completion:"), ^NSString *(NSString **msg) {
    NSString *e = resign_self(st, cid, alongside);
    if (!e) *msg = alongside ? @"Snowstore moved to your certificate ✓ Opening the new Snowstore: it finishes setting itself up and removes this Apple ID copy. If it doesn't open, tap Snowstore on the Home Screen (the new one)."
                             : @"Snowstore was re-signed with this certificate ✓ It may close; open it again.";
    return e;
  }, ^(BOOL ok) {
    if (ok && alongside) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
      BOOL opened = open_app(side_bid(team)); clog_("Certificates: opening the new Snowstore %s", opened ? "✓" : "didn't work; open it from the Home Screen");
    });
  });
}
static void ask_resign_self(UIViewController *vc, NSDictionary *i) {
  BOOL usable; NSString *cs = cert_status(i, &usable);
  if (!usable) { say(vc, @"Can't Use This Certificate", cs); return; }
  NSString *rt = running_team(); BOOL same = rt.length && [rt isEqual:i[@"team"]];
  UIAlertController *a = same
    ? [UIAlertController alertControllerWithTitle:@"Re-sign Snowstore?" message:[NSString stringWithFormat:@"Snowstore is re-signed with \"%@\" and replaced in place. Everything stays. It may close when done; open it again.", i[@"name"]] preferredStyle:UIAlertControllerStyleAlert]
    : [UIAlertController alertControllerWithTitle:@"Move Snowstore to this cert?" message:[NSString stringWithFormat:
        @"Snowstore installs a copy of itself signed with \"%@\" and moves your settings, pairing, app list, app files and certificates into it. "
        @"The new Snowstore opens, sets itself up and removes this Apple ID copy. Apps you installed stay. After that it lasts as long as the certificate and re-signs itself.\n\nNeeds some free storage.", i[@"name"]] preferredStyle:UIAlertControllerStyleAlert];
  [a addAction:[UIAlertAction actionWithTitle:same ? @"Re-sign" : @"Move" style:UIAlertActionStyleDefault handler:^(id x) { start_resign_self(i[@"id"], !same); }]];
  [a addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
  [vc presentViewController:a animated:YES completion:nil];
}
// On foreground: finish a move (remove the old Snowstore), or re-sign in place when the profile is about to expire / the cert has a newer one.
static void auto_self_check(void) {
  if (g_layout_bad) return;
  id st = store(); if (!st || ((BOOL (*)(id, SEL))objc_msgSend)(st, sel_registerName("busy"))) return;
  if ([NSUserDefaults.standardUserDefaults stringForKey:MIG_FROM_KEY].length) { remove_old_snowstore(); return; }
  NSString *cid = self_cert(); bscert_profile run;
  if (!cid || !running_profile(&run)) return;
  NSDictionary *i = cert_info(cid); BOOL u; cert_status(i, &u); if (!u) return;
  NSDate *last = [NSUserDefaults.standardUserDefaults objectForKey:@"BSAutoResignTried"];
  if ([last isKindOfClass:NSDate.class] && -last.timeIntervalSinceNow < 6 * 3600) return;
  NSTimeInterval left = run.expires - NSDate.date.timeIntervalSince1970;
  BOOL newer = [i[@"profileExpires"] timeIntervalSince1970] > run.expires + 86400;
  if (left > 5 * 86400 && !newer) return;
  [NSUserDefaults.standardUserDefaults setObject:NSDate.date forKey:@"BSAutoResignTried"];
  clog_("Certificates: Snowstore's signature %s: re-signing itself with the certificate", newer ? "has a newer profile available" : "expires soon");
  start_resign_self(cid, NO);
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
- (void)reload { _certs = all_certs(); [self.tableView reloadData]; [self banner]; }
- (void)banner {   // 2.32: "Move Snowstore to this cert" while Snowstore still runs on the Apple ID
  NSDictionary *t = move_target();
  if (!t) { self.tableView.tableHeaderView = nil; return; }
  UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
  UIButtonConfiguration *cfg = [UIButtonConfiguration filledButtonConfiguration];
  cfg.title = @"Move Snowstore to this cert"; cfg.subtitle = [NSString stringWithFormat:@"%@ · one tap, keeps your settings, pairing and apps", t[@"name"]];
  cfg.image = [UIImage systemImageNamed:@"arrow.right.circle.fill"]; cfg.imagePadding = 8; cfg.cornerStyle = UIButtonConfigurationCornerStyleLarge;
  cfg.titleAlignment = UIButtonConfigurationTitleAlignmentLeading; b.configuration = cfg;
  __weak BSCertsVC *w = self;
  [b addAction:[UIAction actionWithHandler:^(UIAction *x) { NSDictionary *tt = move_target(); if (tt && w) ask_resign_self(w, tt); }] forControlEvents:UIControlEventTouchUpInside];
  UIView *h = [[UIView alloc] initWithFrame:CGRectMake(0, 0, self.tableView.bounds.size.width, 92)];
  b.frame = CGRectMake(16, 10, h.bounds.size.width - 32, h.bounds.size.height - 20); b.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight; [h addSubview:b];
  h.clipsToBounds = YES;
  self.tableView.tableHeaderView = h;
}
- (NSInteger)numberOfSectionsInTableView:(UITableView *)t { return 3; }
- (NSInteger)tableView:(UITableView *)t numberOfRowsInSection:(NSInteger)s { return s == 0 ? 1 + _certs.count : s == 1 ? (NSInteger)_certs.count : 1; }
- (NSString *)tableView:(UITableView *)t titleForHeaderInSection:(NSInteger)s { return s == 0 ? @"Sign New Apps With" : s == 1 && _certs.count ? @"Snowstore Itself" : nil; }
- (NSString *)tableView:(UITableView *)t titleForFooterInSection:(NSInteger)s {
  return s == 0 ? @"Apps keep the certificate (or Apple ID) they were installed with when they're refreshed. Swipe left to delete a certificate."
                : s == 1 ? (_certs.count ? @"Re-signs Snowstore itself with that certificate, so it lasts until the certificate expires instead of 7 days. Moving from your Apple ID is automatic: Snowstore installs itself signed with the certificate, brings your settings, pairing, apps and certificates along, and removes the Apple ID copy. After that it re-signs itself before the profile expires." : nil)
                : @"Choose the .zip your certificate came in, or the .p12 and .mobileprovision together. A password .txt in the zip is tried automatically. The password is kept in this iPhone's Keychain.";
}
- (UITableViewCell *)tableView:(UITableView *)t cellForRowAtIndexPath:(NSIndexPath *)ip {
  UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
  c.detailTextLabel.numberOfLines = 0; c.detailTextLabel.textColor = UIColor.secondaryLabelColor;
  if (ip.section == 1) {
    NSDictionary *i = _certs[ip.row];
    NSString *rt = running_team(); BOOL same = rt.length && [rt isEqual:i[@"team"]];
    c.textLabel.text = same ? @"Re-sign Snowstore with this cert" : @"Move Snowstore to this cert"; c.textLabel.textColor = self.view.tintColor; c.textLabel.numberOfLines = 0;
    c.detailTextLabel.text = i[@"name"]; c.imageView.image = [UIImage systemImageNamed:@"arrow.triangle.2.circlepath"]; return c;
  }
  if (ip.section == 2) { c.textLabel.text = @"Import Certificate…"; c.textLabel.textColor = self.view.tintColor; c.imageView.image = [UIImage systemImageNamed:@"square.and.arrow.down"]; return c; }
  NSString *active = active_id();
  if (ip.row == 0) {
    c.textLabel.text = @"Apple ID (free, 7 days)"; c.imageView.image = [UIImage systemImageNamed:@"person.crop.circle"];
    c.selectionStyle = UITableViewCellSelectionStyleDefault; c.userInteractionEnabled = YES;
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
  if (ip.section == 1) { ask_resign_self(self, _certs[ip.row]); return; }
  if (ip.section == 2) { __weak BSCertsVC *w = self; [BSCertImporter pickFrom:self done:^{ [w reload]; }]; return; }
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
  c.detailTextLabel.text = a ? cert_info(a)[@"name"] : @"Apple ID";
  if (move_target()) { c.detailTextLabel.text = @"Move Snowstore to cert"; c.detailTextLabel.textColor = UIColor.systemTealColor; }
  c.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
  c.imageView.image = [UIImage systemImageNamed:@"checkmark.seal.fill"]; c.imageView.tintColor = UIColor.systemTealColor;
  return c;
}
static void open_certs(id self) {
  UIViewController *vc = self; BSCertsVC *c = [BSCertsVC new];
  if (vc.navigationController) [vc.navigationController pushViewController:c animated:YES];
  else [vc presentViewController:[[UINavigationController alloc] initWithRootViewController:c] animated:YES completion:nil];
}
static void h_select(id self, SEL _c, UITableView *t, NSIndexPath *ip) {
  NSInteger n = orig_rows(self, @selector(tableView:numberOfRowsInSection:), t, ip.section);
  if (is_my_sec(self, ip.section)) {
    if (ip.row >= n) { [t deselectRowAtIndexPath:ip animated:YES]; open_certs(self); return; }   // "Certificates (.p12)"
    // 2.34: the "Apple ID" row (row 0 while signed in) did nothing when tapped. It now opens Certificates too.
    id st = store();
    if (ip.row == 0 && st && [st respondsToSelector:sel_registerName("signedIn")] && ((BOOL (*)(id, SEL))objc_msgSend)(st, sel_registerName("signedIn"))) {
      [t deselectRowAtIndexPath:ip animated:YES]; open_certs(self); return;
    }
  }
  orig_select(self, _c, t, ip);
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
  if (url.isFileURL && !((BOOL (*)(id, SEL))objc_msgSend)(self, sel_registerName("busy"))) {   // any mode: a download that isn't an IPA gets a clear reason
    BOOL sec = [url startAccessingSecurityScopedResource]; NSString *why = sniff_file(url.path); if (sec) [url stopAccessingSecurityScopedResource];
    if (why && ![why hasPrefix:@"the file is gone"]) {
      clog_("Not installing %s: %s", url.lastPathComponent.UTF8String, why.UTF8String);
      id ui = [self respondsToSelector:sel_registerName("ui")] ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("ui")) : nil;
      SEL fin = sel_registerName("storeFinished:message:");
      if ([ui respondsToSelector:fin]) { ((void (*)(id, SEL, id, id))objc_msgSend)(ui, fin, [NSString stringWithFormat:@"Can't install %@: %@.", url.lastPathComponent, why], nil); return; }
    }
  }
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
  m_close = dlsym(RTLD_MAIN_ONLY, "sl_device_close"); m_err = dlsym(RTLD_MAIN_ONLY, "sl_err"); m_log = dlsym(RTLD_MAIN_ONLY, "sl_log"); m_self_install = dlsym(RTLD_MAIN_ONLY, "sl_rp_set_self_install");
  sl_set_log(fwd_log, NULL);
  m_uninstall = dlsym(RTLD_MAIN_ONLY, "sl_device_uninstall"); m_list = dlsym(RTLD_MAIN_ONLY, "sl_device_list_apps");
  m_asize = dlsym(RTLD_MAIN_ONLY, "slp_plist_array_get_size"); m_aitem = dlsym(RTLD_MAIN_ONLY, "slp_plist_array_get_item");
  m_dstr = dlsym(RTLD_MAIN_ONLY, "sl_dict_str"); m_pfree = dlsym(RTLD_MAIN_ONLY, "slp_plist_free");
  @autoreleasepool { import_migration(); }   // 2.32: a moved Snowstore restores its data before BSStore loads it
  [NSNotificationCenter.defaultCenter addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *n) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ auto_self_check(); });
  }];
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
      hook(st, "makeRoom:ctx:installing:retry:backup:", (IMP)h_make_room, &orig_make_room);
      hook(st, "refreshOne:ctx:", (IMP)h_refresh_one, &orig_refresh_one);
    } else { clog_("Certificates: BSStore methods missing; signing with imported certificates is off"); g_layout_bad = 1; }
    hook(st, "installIPA:", (IMP)h_installIPA, &orig_installIPA);
    hook(objc_getClass("BSApp"), "lifeFraction", (IMP)h_life, &orig_life);
    hook(objc_getClass("BSAppsVC"), "updateSetupCard", (IMP)h_setup_card, &orig_setup_card);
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
