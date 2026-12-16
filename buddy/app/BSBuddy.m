// Snowstore Buddy (BSBuddy.dylib): a second copy of Snowstore, with its own bundle ID, that you install once with your
// certificate (Snowstore 2.30+ certificate install). When the real Snowstore (signed with an Apple ID) expires, open the
// buddy: it downloads the latest Snowstore (the IPA update.json points to) or takes an IPA from Files, and re-signs and
// installs it with the imported certificate, keeping Snowstore's bundle ID so it replaces Snowstore instead of adding a copy.
//
// Everything else is Snowstore's own code: BSCerts.dylib signs (certificate import, Keychain password, single-App-ID
// profiles, app extensions), and Benstore's installer installs over Wi-Fi (LocalDevVPN or No-VPN relay), like any
// certificate install. This dylib only adds:
//   - the "Re-sign Snowstore" prompt (each launch) and its download / Files picker,
//   - a wrapper on -[BSStore installSource:cache:forced:ctx:app:] that, for the install it started, passes Snowstore's bundle
//     ID as "forced" (BSCerts then keeps it instead of picking a new one) and explains iOS's different-team refusal,
//   - and refuses Apple ID self-refresh of the buddy (that path would install over Snowstore's ID).
// Loaded by an extra LC_LOAD_WEAK_DYLIB @executable_path/BSBuddy.dylib (addon/tools/inject.py), buddy IPA only.
#import <UIKit/UIKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <CommonCrypto/CommonDigest.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <stdarg.h>
#include "miniz.h"

#define FEED @"https://benjaminsoble91-eng.github.io/benstore/update.json"
#define SNOW_BID @"com.mymculture.benstore"
#define BUDDY_PREFIX @"com.mymculture.snowstorebuddy"

// ---------- Benstore's own functions (main executable) ----------
typedef void *plist_t;
static void (*m_log)(const char *, ...);
static int (*m_list)(void *dev, plist_t *out);   // sl_device_list_apps; the device is the first field of Benstore's ctx_t
static uint32_t (*m_asize)(plist_t);
static plist_t (*m_aitem)(plist_t, uint32_t);
static const char *(*m_dstr)(plist_t, const char *);
static void (*m_pfree)(plist_t);
static void blog(NSString *fmt, ...) {
  va_list ap; va_start(ap, fmt); NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap]; va_end(ap);
  if (m_log) m_log("%s", s.UTF8String); else NSLog(@"%@", s);
}
static id store(void) { Class c = objc_getClass("BSStore"); return c ? ((id (*)(id, SEL))objc_msgSend)(c, sel_registerName("shared")) : nil; }
static BOOL store_busy(void) { id s = store(); return s && [s respondsToSelector:sel_registerName("busy")] && ((BOOL (*)(id, SEL))objc_msgSend)(s, sel_registerName("busy")); }
static BOOL has_cert(void) {   // BSCerts keeps the selected certificate's id here
  NSString *a = [NSUserDefaults.standardUserDefaults stringForKey:@"BSCertActive"]; return a.length > 0;
}

// ---------- the install we started ----------
static NSDate *g_armed;   // set right before -installIPA: for Snowstore; the next new-app install is that one
static NSString *(*orig_src)(id, SEL, NSString *, NSString *, NSString *, void *, id);

// Snowstore's bundle ID on this iPhone (so the new copy replaces it): an installed app whose executable is "Benstore",
// that isn't this buddy. com.mymculture.benstore wins; otherwise e.g. com.mymculture.benstore.<TEAM> from an Apple ID install.
static NSString *installed_snowstore(void *c) {
  if (!m_list || !m_asize || !m_aitem || !m_dstr || !c) return nil;
  plist_t arr = NULL; if (m_list(c, &arr) || !arr) { if (arr && m_pfree) m_pfree(arr); return nil; }
  NSString *found = nil, *me = NSBundle.mainBundle.bundleIdentifier;
  for (uint32_t i = 0; i < m_asize(arr); i++) {
    plist_t a = m_aitem(arr, i); const char *b = m_dstr(a, "CFBundleIdentifier"), *x = m_dstr(a, "CFBundleExecutable");
    if (!b || !x || strcmp(x, "Benstore")) continue;
    NSString *bid = @(b); if (!bid || [bid isEqual:me] || [bid hasPrefix:BUDDY_PREFIX]) continue;
    if ([bid isEqual:SNOW_BID] || !found) found = bid;
  }
  if (m_pfree) m_pfree(arr);
  return found;
}
static NSString *h_src(id self, SEL _c, NSString *src, NSString *cacheDir, NSString *forced, void *c, id app) {
  if ([cacheDir isEqual:@"_self"])
    return @"Snowstore Buddy doesn't refresh itself with an Apple ID: it stays signed by your certificate. To re-sign the buddy, install it again from Snowstore with the certificate.";
  BOOL mine = NO;
  @synchronized (NSUserDefaults.class) { if (g_armed && -g_armed.timeIntervalSinceNow < 900 && src.length && !forced.length) { mine = YES; g_armed = nil; } }
  if (!mine) return orig_src(self, _c, src, cacheDir, forced, c, app);
  if (!has_cert()) return @"Import your certificate first: Settings → Apple ID → Certificates (the zip from Flarestore, or the .p12 and .mobileprovision).";
  NSString *target = installed_snowstore(c) ?: SNOW_BID;
  blog(@"Snowstore Buddy: re-signing Snowstore with the certificate as %@ (replaces the Snowstore on this iPhone)", target);
  NSString *e = orig_src(self, _c, src, cacheDir, target, c, app);
  if ([e containsString:@"MismatchedApplicationIdentifierEntitlement"] || [e containsString:@"signed by a different team"])
    return [NSString stringWithFormat:@"iOS won't let a different team replace the Snowstore that's on this iPhone (it was signed with your Apple ID). "
            "Delete Snowstore from the Home Screen, then open Snowstore Buddy and re-sign again. Deleting it removes Snowstore's data "
            "(settings, pairing, imported certificates and its app list); apps it installed stay on the iPhone. "
            "From then on, re-signing with this certificate replaces Snowstore in place and keeps its data.\n\n(%@)", e];
  if (!e) blog(@"Snowstore Buddy: Snowstore re-signed with the certificate ✓");
  return e;
}

// ---------- IPA checks ----------
static NSString *ipa_bundle_id(NSString *path) {
  mz_zip_archive z; memset(&z, 0, sizeof z); if (!mz_zip_reader_init_file(&z, path.fileSystemRepresentation, 0)) return nil;
  NSString *bid = nil;
  for (mz_uint i = 0; i < mz_zip_reader_get_num_files(&z) && !bid; i++) {
    char name[1024]; mz_zip_reader_get_filename(&z, i, name, sizeof name);
    const char *p = strstr(name, ".app/Info.plist");
    if (strncmp(name, "Payload/", 8) || !p || p[15] || strchr(name + 8, '/') != p + 4) continue;
    size_t n = 0; void *d = mz_zip_reader_extract_to_heap(&z, i, &n, 0); if (!d) continue;
    NSDictionary *pl = [NSPropertyListSerialization propertyListWithData:[NSData dataWithBytesNoCopy:d length:n freeWhenDone:NO] options:0 format:NULL error:nil];
    if ([pl isKindOfClass:NSDictionary.class] && [pl[@"CFBundleIdentifier"] isKindOfClass:NSString.class]) bid = [pl[@"CFBundleIdentifier"] copy];
    mz_free(d);
  }
  mz_zip_reader_end(&z); return bid;
}
static NSString *sha256_file(NSString *path) {
  NSInputStream *in = [NSInputStream inputStreamWithFileAtPath:path]; if (!in) return nil; [in open];
  CC_SHA256_CTX c; CC_SHA256_Init(&c); uint8_t *buf = malloc(1 << 16); NSInteger n;
  while ((n = [in read:buf maxLength:1 << 16]) > 0) CC_SHA256_Update(&c, buf, (CC_LONG)n);
  free(buf); [in close]; if (n < 0) return nil;
  unsigned char d[32]; CC_SHA256_Final(d, &c); NSMutableString *h = [NSMutableString string];
  for (int i = 0; i < 32; i++) [h appendFormat:@"%02x", d[i]]; return h;
}

// ---------- UI ----------
static UIViewController *top_vc(void) {
  UIWindow *w = nil;
  for (UIScene *s in UIApplication.sharedApplication.connectedScenes) if ([s isKindOfClass:UIWindowScene.class]) for (UIWindow *x in ((UIWindowScene *)s).windows) if (x.isKeyWindow) w = x;
  UIViewController *v = w.rootViewController; while (v.presentedViewController) v = v.presentedViewController; return v;
}
static void say(NSString *title, NSString *msg) {
  dispatch_async(dispatch_get_main_queue(), ^{
    UIAlertController *a = [UIAlertController alertControllerWithTitle:title message:msg preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleCancel handler:nil]];
    [top_vc() presentViewController:a animated:YES completion:nil];
  });
}
static void start_install(NSString *path) {
  dispatch_async(dispatch_get_main_queue(), ^{
    if (store_busy()) { say(@"Snowstore Buddy", @"Busy with another job. Try again when it's done."); return; }
    if (!orig_src) { say(@"Snowstore Buddy", @"This Snowstore build doesn't have the install hook the buddy needs (Settings → Logs)."); return; }
    NSString *bid = ipa_bundle_id(path);
    if (![bid isEqual:SNOW_BID]) { say(@"Not Snowstore", [NSString stringWithFormat:@"That IPA is %@, not Snowstore (%@). Pick Benstore.ipa / Snowstore.ipa.", bid ?: @"not a readable IPA", SNOW_BID]); return; }
    @synchronized (NSUserDefaults.class) { g_armed = NSDate.date; }
    blog(@"Snowstore Buddy: installing %@", path.lastPathComponent);
    ((void (*)(id, SEL, NSURL *))objc_msgSend)(store(), sel_registerName("installIPA:"), [NSURL fileURLWithPath:path]);
  });
}
static void resign_latest(void) {
  UIAlertController *wait = [UIAlertController alertControllerWithTitle:@"Downloading Snowstore…" message:@"Getting the latest Benstore.ipa" preferredStyle:UIAlertControllerStyleAlert];
  [top_vc() presentViewController:wait animated:YES completion:nil];
  void (^fail)(NSString *) = ^(NSString *m) { dispatch_async(dispatch_get_main_queue(), ^{ [wait dismissViewControllerAnimated:YES completion:^{ say(@"Couldn't download Snowstore", m); }]; }); };
  NSURLRequest *rq = [NSURLRequest requestWithURL:[NSURL URLWithString:FEED] cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:30];
  [[NSURLSession.sharedSession dataTaskWithRequest:rq completionHandler:^(NSData *data, NSURLResponse *r, NSError *e) {
    NSDictionary *j = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    NSDictionary *ios = [j isKindOfClass:NSDictionary.class] && [j[@"ios"] isKindOfClass:NSDictionary.class] ? j[@"ios"] : nil;
    NSURL *u = [ios[@"url"] isKindOfClass:NSString.class] ? [NSURL URLWithString:ios[@"url"]] : nil;
    NSString *want = [ios[@"sha256"] isKindOfClass:NSString.class] ? [ios[@"sha256"] lowercaseString] : nil, *ver = [j[@"version"] description] ?: @"?";
    if (!u) { fail(e ? e.localizedDescription : @"update.json couldn't be read."); return; }
    [[NSURLSession.sharedSession downloadTaskWithURL:u completionHandler:^(NSURL *loc, NSURLResponse *r2, NSError *e2) {
      NSInteger code = [r2 isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)r2).statusCode : 0;
      if (e2 || !loc || code != 200) { fail(e2 ? e2.localizedDescription : [NSString stringWithFormat:@"HTTP %ld", (long)code]); return; }
      NSString *dst = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"Snowstore-%@.ipa", ver]];
      [NSFileManager.defaultManager removeItemAtPath:dst error:nil];
      if (![NSFileManager.defaultManager moveItemAtURL:loc toURL:[NSURL fileURLWithPath:dst] error:nil]) { fail(@"Couldn't save the download."); return; }
      if (want.length && ![sha256_file(dst) isEqual:want]) { [NSFileManager.defaultManager removeItemAtPath:dst error:nil]; fail(@"The download doesn't match update.json's checksum. Try again."); return; }
      blog(@"Snowstore Buddy: downloaded Snowstore %@ (sha256 OK)", ver);
      dispatch_async(dispatch_get_main_queue(), ^{ [wait dismissViewControllerAnimated:YES completion:^{ start_install(dst); }]; });
    }] resume];
  }] resume];
}

@interface BSBuddyPicker : NSObject <UIDocumentPickerDelegate>
@end
static BSBuddyPicker *g_picker;
@implementation BSBuddyPicker
- (void)documentPicker:(UIDocumentPickerViewController *)c didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
  NSURL *u = urls.firstObject; g_picker = nil; if (!u) return;
  BOOL sec = [u startAccessingSecurityScopedResource];
  NSString *dst = [NSTemporaryDirectory() stringByAppendingPathComponent:@"Snowstore-picked.ipa"];
  [NSFileManager.defaultManager removeItemAtPath:dst error:nil];
  NSError *e; BOOL ok = [NSFileManager.defaultManager copyItemAtURL:u toURL:[NSURL fileURLWithPath:dst] error:&e];
  if (sec) [u stopAccessingSecurityScopedResource];
  if (!ok) { say(@"Couldn't read that file", e.localizedDescription); return; }
  start_install(dst);
}
- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)c { g_picker = nil; }
@end
static void pick_ipa(void) {
  NSMutableArray *types = [NSMutableArray arrayWithObject:UTTypeZIP]; UTType *ipa = [UTType typeWithIdentifier:@"com.apple.itunes.ipa"]; if (ipa) [types addObject:ipa];
  [types addObject:UTTypeData];
  UIDocumentPickerViewController *p = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:types asCopy:YES];
  g_picker = [BSBuddyPicker new]; p.delegate = g_picker; [top_vc() presentViewController:p animated:YES completion:nil];
}
static void show_menu(void) {
  if (store_busy()) return;
  NSString *msg = has_cert()
    ? @"Re-sign Snowstore with your certificate and install it over the Snowstore on this iPhone (Wi-Fi, same as any certificate install)."
    : @"First import your certificate: Settings → Apple ID → Certificates (the Flarestore zip, or .p12 + .mobileprovision). Then reopen the buddy.";
  UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Snowstore Buddy" message:msg preferredStyle:UIAlertControllerStyleAlert];
  if (has_cert()) {
    [a addAction:[UIAlertAction actionWithTitle:@"Re-sign latest Snowstore" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) { resign_latest(); }]];
    [a addAction:[UIAlertAction actionWithTitle:@"Re-sign an IPA from Files…" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) { pick_ipa(); }]];
  }
  [a addAction:[UIAlertAction actionWithTitle:@"Not now" style:UIAlertActionStyleCancel handler:nil]];
  UIViewController *t = top_vc(); if ([t isKindOfClass:UIAlertController.class]) return;
  [t presentViewController:a animated:YES completion:nil];
}

__attribute__((constructor)) static void bs_buddy_init(void) {
  m_log = dlsym(RTLD_MAIN_ONLY, "sl_log"); m_list = dlsym(RTLD_MAIN_ONLY, "sl_device_list_apps");
  m_asize = dlsym(RTLD_MAIN_ONLY, "slp_plist_array_get_size"); m_aitem = dlsym(RTLD_MAIN_ONLY, "slp_plist_array_get_item");
  m_dstr = dlsym(RTLD_MAIN_ONLY, "sl_dict_str"); m_pfree = dlsym(RTLD_MAIN_ONLY, "slp_plist_free");
  dispatch_async(dispatch_get_main_queue(), ^{ dispatch_async(dispatch_get_main_queue(), ^{   // after BSCerts wraps installSource: wrap its hook
    Class st = objc_getClass("BSStore"); Method m = st ? class_getInstanceMethod(st, sel_registerName("installSource:cache:forced:ctx:app:")) : NULL;
    if (m) orig_src = (void *)method_setImplementation(m, (IMP)h_src); else blog(@"Snowstore Buddy: installSource not found; re-signing is off");
  }); });
  __block BOOL shown = NO;
  [NSNotificationCenter.defaultCenter addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *n) {
    if (shown) return; shown = YES;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ show_menu(); });
  }];
}
