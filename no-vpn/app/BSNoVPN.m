// No-VPN mode (Snowstore 2.23): install without LocalDevVPN.
// A relay on the home Wi-Fi (bsrelay on a Mac/Linux box, or xddxdd/sidestore-vpn) swaps the source/destination of packets
// sent to the device address (10.7.0.1 by default) and sends them back, so the iPhone's pairing service sees a Wi-Fi
// connection from 10.7.0.1, the same thing LocalDevVPN produces on the phone. Benstore's own connection code already talks
// to that address, so this only changes how Benstore waits for it, what it says when it fails, and adds the Settings rows.
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <sys/select.h>

#include <dlfcn.h>
#include <stdarg.h>
// Log into Benstore's own log (Settings → Logs) when its logger is exported, otherwise to the system log.
static void bs_log(const char *fmt, ...) {
  static void (*sl)(const char *, ...); static int looked;
  if (!looked) { looked = 1; sl = (void (*)(const char *, ...))dlsym(RTLD_DEFAULT, "sl_log"); }
  char buf[512]; va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof buf, fmt, ap); va_end(ap);
  if (sl) sl("%s", buf); else NSLog(@"[Snowstore] %s", buf);
}
#define NOVPN_KEY @"NoVPNMode"
#define RELAY_GUIDE @"https://github.com/benjaminsoble91-eng/benstore/blob/main/no-vpn/README.md"

static BOOL novpn_on(void) { return [NSUserDefaults.standardUserDefaults boolForKey:NOVPN_KEY]; }

static BOOL on_wifi(void) {
  struct ifaddrs *ifs = NULL, *i; BOOL on = NO; if (getifaddrs(&ifs)) return YES;
  for (i = ifs; i; i = i->ifa_next)
    if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET && !strcmp(i->ifa_name, "en0") && (i->ifa_flags & IFF_UP) && (i->ifa_flags & IFF_RUNNING)) { on = YES; break; }
  freeifaddrs(ifs); return on;
}
static BOOL reach(const char *host, int port, int ms) {
  int fd = socket(AF_INET, SOCK_STREAM, 0); if (fd < 0) return NO;
  struct sockaddr_in a = {0}; a.sin_len = sizeof a; a.sin_family = AF_INET; a.sin_port = htons(port);
  if (inet_pton(AF_INET, host, &a.sin_addr) != 1) { close(fd); return NO; }
  fcntl(fd, F_SETFL, O_NONBLOCK); BOOL ok = NO;
  if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0) ok = YES;
  else if (errno == EINPROGRESS) { fd_set w; FD_ZERO(&w); FD_SET(fd, &w); struct timeval tv = {ms / 1000, (ms % 1000) * 1000};
    if (select(fd + 1, NULL, &w, NULL, &tv) == 1) { int e = 0; socklen_t l = sizeof e; getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &l); ok = e == 0; } }
  close(fd); return ok;
}
static NSString *dev_addr(id store) {
  NSString *a = [store respondsToSelector:@selector(deviceAddress)] ? ((id (*)(id, SEL))objc_msgSend)(store, @selector(deviceAddress)) : nil;
  return a.length ? a : @"10.7.0.1";
}
static int probe_port(id store) {
  SEL s = sel_registerName("probePort");
  if ([store respondsToSelector:s]) return ((int (*)(id, SEL))objc_msgSend)(store, s);
  return NSProcessInfo.processInfo.operatingSystemVersion.majorVersion < 17 ? 62078 : 49152;
}
static void set_connected(id store, BOOL ok) {
  SEL s = sel_registerName("setVpnConnected:");
  if ([store respondsToSelector:s]) ((void (*)(id, SEL, BOOL))objc_msgSend)(store, s, ok);
}
static NSString *help_text(id store) {
  if (!on_wifi()) return @"No-VPN mode needs your home Wi-Fi: the relay that loops the connection back to this iPhone runs there. Connect to that Wi-Fi, or turn No-VPN mode off (Settings → Loopback VPN) to use LocalDevVPN.";
  NSString *a = dev_addr(store);
  return [NSString stringWithFormat:@"No-VPN mode: nothing answered at %@. Make sure bsrelay (or sidestore-vpn) is running on a computer on this Wi-Fi and your router sends %@ to it (Settings → Loopback VPN → Relay Setup). Or turn No-VPN mode off to use LocalDevVPN.", a, a];
}
// Rewrite LocalDevVPN advice in messages when No-VPN mode is on.
static NSString *rewrite(id store, NSString *s) {
  if (!s || !novpn_on() || ![s isKindOfClass:NSString.class] || [s rangeOfString:@"LocalDevVPN"].location == NSNotFound) return s;
  if ([s hasPrefix:@"Connected to "]) return [s stringByReplacingOccurrencesOfString:@"LocalDevVPN and the pairing are" withString:@"The network relay (No-VPN mode) and the pairing are"];
  if ([s hasPrefix:@"Lost the LocalDevVPN connection"]) {
    NSRange r = [s rangeOfString:@"\n\n("];
    return [@"Lost the connection through the network relay a few times in a row. Stay on the same Wi-Fi, keep Snowstore open until it finishes, and try again." stringByAppendingString:r.location != NSNotFound ? [s substringFromIndex:r.location] : @""];
  }
  NSRange cut = [s rangeOfString:@"\n\nMake sure LocalDevVPN"];
  if (cut.location != NSNotFound) return [[s substringToIndex:cut.location] stringByAppendingFormat:@"\n\n%@", help_text(store)];
  return help_text(store);
}

// ---- Shadowrocket as the loop (2.38) ----
// Benstore only tests whether the device address answers, so any VPN app that loops 10.7.0.1 back to the phone works.
// Shadowrocket does that once Settings > Other > Include Route 10.7.0.1/32 is on. The app's own texts and buttons only
// know LocalDevVPN, so name (and open) the VPN app that is really on this iPhone.
#define ROCKET_STEPS @"In Shadowrocket: Settings → Other → turn on Include Route 10.7.0.1/32, then disconnect and reconnect. No such switch? Update Shadowrocket."
static _Atomic BOOL g_rocket, g_ldv;
static void look_for_vpns(void) {   // main thread; the schemes are in Info.plist's LSApplicationQueriesSchemes
  UIApplication *a = UIApplication.sharedApplication;
  g_rocket = [a canOpenURL:[NSURL URLWithString:@"shadowrocket://"]];
  g_ldv = [a canOpenURL:[NSURL URLWithString:@"localdevvpn://"]];
}
static NSString *vpn_name(void) { return g_ldv ? @"LocalDevVPN or Shadowrocket" : @"Shadowrocket"; }
static void open_scheme(NSString *u) { [UIApplication.sharedApplication openURL:[NSURL URLWithString:u] options:@{} completionHandler:nil]; }
static NSString *name_vpn(NSString *s) {
  if (!g_rocket || ![s isKindOfClass:NSString.class] || [s rangeOfString:@"LocalDevVPN"].location == NSNotFound) return s;
  if ([s hasPrefix:@"Connected to "]) return [s stringByReplacingOccurrencesOfString:@"LocalDevVPN and" withString:@"The VPN loop and"];
  if ([s rangeOfString:@"Include Route"].location != NSNotFound) return s;
  return [[s stringByReplacingOccurrencesOfString:@"LocalDevVPN" withString:vpn_name()] stringByAppendingFormat:@"\n\n%@", ROCKET_STEPS];
}
static NSString *fix_text(id store, NSString *s) { return novpn_on() ? rewrite(store, s) : name_vpn(s); }

static void (*orig_waiting)(id, SEL, BOOL);
static void h_waiting(id self, SEL _c, BOOL waiting) {
  static UIAlertController *sheet;
  if (waiting) look_for_vpns();
  if (!waiting || !g_rocket) {
    if (sheet) { UIAlertController *x = sheet; sheet = nil; [x dismissViewControllerAnimated:NO completion:nil]; }
    orig_waiting(self, _c, waiting); return;
  }
  UIViewController *top = self; while (top.presentedViewController && !top.presentedViewController.isBeingDismissed) top = top.presentedViewController;
  sheet = [UIAlertController alertControllerWithTitle:@"Connect your VPN"
    message:[NSString stringWithFormat:@"Nothing is looping %@ back to this iPhone yet.\n\n%@\n\nGravitonium carries on by itself as soon as it answers.", dev_addr(((id (*)(id, SEL))objc_msgSend)(objc_getClass("BSStore"), sel_registerName("shared"))), ROCKET_STEPS]
    preferredStyle:UIAlertControllerStyleAlert];
  [sheet addAction:[UIAlertAction actionWithTitle:@"Open Shadowrocket" style:UIAlertActionStyleDefault handler:^(id x) { open_scheme(@"shadowrocket://"); sheet = nil; }]];
  if (g_ldv) [sheet addAction:[UIAlertAction actionWithTitle:@"Open LocalDevVPN" style:UIAlertActionStyleDefault handler:^(id x) { open_scheme(@"localdevvpn://"); sheet = nil; }]];
  [sheet addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:^(id x) {
    id st = ((id (*)(id, SEL))objc_msgSend)(objc_getClass("BSStore"), sel_registerName("shared"));
    ((void (*)(id, SEL, BOOL))objc_msgSend)(st, sel_registerName("setCancelVPNWait:"), YES); sheet = nil; }]];
  [top presentViewController:sheet animated:YES completion:nil];
  @try { UILabel *l = [self valueForKeyPath:@"status.label"]; if ([l isKindOfClass:UILabel.class]) l.text = @"Waiting for the VPN…"; } @catch (NSException *e) {}
  [NSNotificationCenter.defaultCenter postNotificationName:@"BSStateChanged" object:nil];
}
// "Finish setup" card on the main screen
static id (*orig_setuprow)(id, SEL, NSString *, BOOL, NSString *, NSString *, SEL);
static id h_setuprow(id self, SEL _c, NSString *title, BOOL done, NSString *detail, NSString *btn, SEL act) {
  if (!novpn_on() && g_rocket && [title hasPrefix:@"LocalDevVPN"]) {
    title = @"VPN loop connected";
    if ([detail hasPrefix:@"Free on the App Store"]) detail = @"Shadowrocket: Settings → Other → Include Route 10.7.0.1/32, then reconnect.";
  }
  return orig_setuprow(self, _c, title, done, detail, btn, act);
}
static void (*orig_openvpn)(id, SEL);
static void h_openvpn(id self, SEL _c) { if (g_rocket && !g_ldv) open_scheme(@"shadowrocket://"); else orig_openvpn(self, _c); }

// ---- BSStore hooks ----
static BOOL (*orig_wait)(id, SEL);
static BOOL h_wait(id self, SEL _c) {
  if (!novpn_on()) return orig_wait(self, _c);
  const char *h = dev_addr(self).UTF8String; int port = probe_port(self);
  BOOL ok = on_wifi() && (reach(h, port, 1500) || reach(h, port, 3000));
  if (!ok) bs_log("No-VPN mode: no answer from %s:%d through the network relay", h, port);
  set_connected(self, ok); return ok;
}
static BOOL (*orig_cell)(id, SEL);
static BOOL h_cell(id self, SEL _c) { return novpn_on() ? NO : orig_cell(self, _c); }   // the relay lives on Wi-Fi: no cellular trick
static id (*orig_connect)(id, SEL, void *);
static id h_connect(id self, SEL _c, void *ctx) { return fix_text(self, orig_connect(self, _c, ctx)); }
static id (*orig_onphone)(id, SEL, id);
static id h_onphone(id self, SEL _c, id e) { return fix_text(self, orig_onphone(self, _c, e)); }
static id (*orig_friendly)(id, SEL, id);
static id h_friendly(id cls, SEL _c, id e) { return fix_text(nil, orig_friendly(cls, _c, e)); }

// ---- Settings: rows added to the "Loopback VPN" section ----
static NSInteger (*orig_rows)(id, SEL, UITableView *, NSInteger);
static id (*orig_header)(id, SEL, UITableView *, NSInteger);
static id (*orig_footer)(id, SEL, UITableView *, NSInteger);
static id (*orig_cellfor)(id, SEL, UITableView *, NSIndexPath *);
static void (*orig_select)(id, SEL, UITableView *, NSIndexPath *);
static NSInteger g_vpn_sec = -1, g_vpn_rows = 1;

static BOOL is_vpn_sec(id self, UITableView *t, NSInteger s) {
  if (g_vpn_sec >= 0) return s == g_vpn_sec;
  if (!orig_header) return NO;
  NSString *h = orig_header(self, @selector(tableView:titleForHeaderInSection:), t, s);
  if ([h isKindOfClass:NSString.class] && [h rangeOfString:@"VPN"].location != NSNotFound) {
    g_vpn_sec = s; g_vpn_rows = orig_rows(self, @selector(tableView:numberOfRowsInSection:), t, s); return YES;
  }
  return NO;
}
static NSInteger h_rows(id self, SEL _c, UITableView *t, NSInteger s) {
  NSInteger n = orig_rows(self, _c, t, s);
  if (!is_vpn_sec(self, t, s)) return n;
  g_vpn_rows = n; return n + (novpn_on() ? 3 : 1);
}
static id h_footer(id self, SEL _c, UITableView *t, NSInteger s) {
  id f = orig_footer ? orig_footer(self, _c, t, s) : nil;
  if (!is_vpn_sec(self, t, s)) return f;
  if (novpn_on()) return [NSString stringWithFormat:@"No-VPN mode is on: a relay on your Wi-Fi (bsrelay on a Mac, or sidestore-vpn on Linux or your router) loops %@ back to this iPhone, so LocalDevVPN isn't needed. Works on that Wi-Fi only.", dev_addr(objc_getClass("BSStore") ? ((id (*)(id, SEL))objc_msgSend)(objc_getClass("BSStore"), sel_registerName("shared")) : nil)];
  if (g_rocket) return [NSString stringWithFormat:@"Gravitonium installs apps by talking to this iPhone through a local VPN loop (nothing leaves your phone). Shadowrocket can be that loop.\n\n%@", ROCKET_STEPS];
  return [(f ?: @"") stringByAppendingString:@"\n\nNo LocalDevVPN? Turn on No-VPN mode and run the relay (bsrelay) on your Wi-Fi network instead."];
}
static UIColor *accent(void) { return [UIColor colorWithRed:1.0 green:0.58 blue:0.16 alpha:1]; }
static id store_shared(void) { Class c = objc_getClass("BSStore"); return c ? ((id (*)(id, SEL))objc_msgSend)(c, sel_registerName("shared")) : nil; }
static void toggle_novpn(id self, SEL _c, UISwitch *sw) {
  [NSUserDefaults.standardUserDefaults setBool:sw.on forKey:NOVPN_KEY];
  bs_log(sw.on ? "No-VPN mode turned on (network relay)" : "No-VPN mode turned off (LocalDevVPN)");
  [((UITableViewController *)self).tableView reloadData];
  id st = store_shared(); SEL chk = sel_registerName("checkVPN:");
  if (st && [st respondsToSelector:chk]) ((void (*)(id, SEL, id))objc_msgSend)(st, chk, ^(BOOL ok) { [((UITableViewController *)self).tableView reloadData]; });
  if (sw.on) {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"No-VPN mode" message:[NSString stringWithFormat:@"Snowstore will reach this iPhone through a relay on your Wi-Fi instead of LocalDevVPN. Run bsrelay on a computer on this Wi-Fi and have your router send %@ to it. Tap Relay Setup for the steps.", dev_addr(st)] preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [(UIViewController *)self presentViewController:a animated:YES completion:nil];
  }
}
static id h_cellfor(id self, SEL _c, UITableView *t, NSIndexPath *ip) {
  if (!is_vpn_sec(self, t, ip.section)) return orig_cellfor(self, _c, t, ip);
  if (ip.row < g_vpn_rows) {
    UITableViewCell *o = orig_cellfor(self, _c, t, ip);
    if (g_rocket && !g_ldv && [o.textLabel.text hasPrefix:@"Get LocalDevVPN"]) { o.textLabel.text = @"Shadowrocket"; o.detailTextLabel.text = @"Open"; }
    return o;
  }
  NSInteger r = ip.row - g_vpn_rows; id st = store_shared();
  UITableViewCell *c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:nil];
  if (r == 0) {
    c.textLabel.text = @"No-VPN mode (Wi-Fi relay)"; c.textLabel.adjustsFontSizeToFitWidth = YES;
    UISwitch *sw = [UISwitch new]; sw.on = novpn_on(); sw.onTintColor = accent();
    [sw addTarget:self action:@selector(bs_toggleNoVPN:) forControlEvents:UIControlEventValueChanged];
    c.accessoryView = sw; c.selectionStyle = UITableViewCellSelectionStyleNone;
    c.imageView.image = [UIImage systemImageNamed:@"wifi"]; c.imageView.tintColor = UIColor.systemGreenColor;
  } else if (r == 1) {
    c.textLabel.text = @"Relay Address"; c.detailTextLabel.text = dev_addr(st); c.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    c.imageView.image = [UIImage systemImageNamed:@"network"]; c.imageView.tintColor = UIColor.systemBlueColor;
  } else {
    c.textLabel.text = @"Relay Setup"; c.detailTextLabel.text = @"Guide"; c.textLabel.textColor = accent();
    c.imageView.image = [UIImage systemImageNamed:@"questionmark.circle.fill"]; c.imageView.tintColor = UIColor.systemBlueColor;
  }
  return c;
}
static void edit_address(UIViewController *vc) {
  id st = store_shared();
  UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Relay Address" message:@"The address the relay loops back to this iPhone. Leave 10.7.0.1 unless you started bsrelay with another one." preferredStyle:UIAlertControllerStyleAlert];
  [a addTextFieldWithConfigurationHandler:^(UITextField *f) { f.text = dev_addr(st); f.placeholder = @"10.7.0.1"; f.keyboardType = UIKeyboardTypeDecimalPad; }];
  void (^save)(NSString *) = ^(NSString *v) {
    SEL s = sel_registerName("setDeviceAddress:");
    if (st && [st respondsToSelector:s]) ((void (*)(id, SEL, id))objc_msgSend)(st, s, v); else [NSUserDefaults.standardUserDefaults setObject:v.length ? v : nil forKey:@"DeviceAddress"];
    if ([vc isKindOfClass:UITableViewController.class]) [((UITableViewController *)vc).tableView reloadData];
  };
  [a addAction:[UIAlertAction actionWithTitle:@"Reset" style:UIAlertActionStyleDestructive handler:^(id x) { save(@""); }]];
  [a addAction:[UIAlertAction actionWithTitle:@"Save" style:UIAlertActionStyleDefault handler:^(id x) {
    NSString *v = [a.textFields[0].text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet]; struct in_addr ia;
    if (v.length && inet_pton(AF_INET, v.UTF8String, &ia) != 1) return;   // not an IPv4 address: keep the old one
    save(v); }]];
  [vc presentViewController:a animated:YES completion:nil];
}
static void h_select(id self, SEL _c, UITableView *t, NSIndexPath *ip) {
  if (is_vpn_sec(self, t, ip.section) && ip.row == 0 && g_vpn_rows == 1 && g_rocket && !g_ldv) { [t deselectRowAtIndexPath:ip animated:YES]; open_scheme(@"shadowrocket://"); return; }
  if (!is_vpn_sec(self, t, ip.section) || ip.row < g_vpn_rows) { orig_select(self, _c, t, ip); return; }
  [t deselectRowAtIndexPath:ip animated:YES];
  NSInteger r = ip.row - g_vpn_rows;
  if (r == 1) edit_address(self);
  else if (r == 2) [UIApplication.sharedApplication openURL:[NSURL URLWithString:RELAY_GUIDE] options:@{} completionHandler:nil];
}

static BOOL hook(Class c, const char *sel, IMP imp, void *orig) {
  Method m = c ? class_getInstanceMethod(c, sel_registerName(sel)) : NULL;
  if (!m) { bs_log("No-VPN mode: %s not found, hook skipped", sel); return NO; }
  *(IMP *)orig = method_setImplementation(m, imp); return YES;
}
void bs_novpn_install(void) {
  Class st = objc_getClass("BSStore"), vc = objc_getClass("BSSettingsVC");
  hook(st, "waitForVPN", (IMP)h_wait, &orig_wait);
  hook(st, "cellularInstalls", (IMP)h_cell, &orig_cell);
  hook(st, "connect:", (IMP)h_connect, &orig_connect);
  hook(st, "onPhone:", (IMP)h_onphone, &orig_onphone);
  if (st) hook(object_getClass(st), "friendly:", (IMP)h_friendly, &orig_friendly);
  look_for_vpns();
  [NSNotificationCenter.defaultCenter addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *n) { look_for_vpns(); }];
  hook(objc_getClass("BSTabs"), "storeWaitingForVPN:", (IMP)h_waiting, &orig_waiting);
  hook(objc_getClass("BSAppsVC"), "setupRow:done:detail:button:action:", (IMP)h_setuprow, &orig_setuprow);
  hook(objc_getClass("BSAppsVC"), "openVPN", (IMP)h_openvpn, &orig_openvpn);
  if (!vc) return;
  Method hm = class_getInstanceMethod(vc, @selector(tableView:titleForHeaderInSection:));
  orig_header = hm ? (void *)method_getImplementation(hm) : NULL;
  class_addMethod(vc, @selector(bs_toggleNoVPN:), (IMP)toggle_novpn, "v24@0:8@16");
  if (!hook(vc, "tableView:numberOfRowsInSection:", (IMP)h_rows, &orig_rows)) return;
  hook(vc, "tableView:cellForRowAtIndexPath:", (IMP)h_cellfor, &orig_cellfor);
  hook(vc, "tableView:didSelectRowAtIndexPath:", (IMP)h_select, &orig_select);
  if (!hook(vc, "tableView:titleForFooterInSection:", (IMP)h_footer, &orig_footer))
    class_addMethod(vc, @selector(tableView:titleForFooterInSection:), (IMP)h_footer, "@32@0:8@16q24");
}

__attribute__((constructor)) static void bs_novpn_init(void) {
  // after BSStrip's own hooks (installed in its constructor): wrap them, don't replace them
  dispatch_async(dispatch_get_main_queue(), ^{ bs_novpn_install(); });
}
