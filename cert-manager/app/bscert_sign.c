// See bscert_sign.h.
#include "bscert_sign.h"
#include "bscert_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <unistd.h>
#include <sys/stat.h>

static __thread const bscert_signer *g_signer;
static __thread char g_bid[600];
static __thread char g_cache[4096];
static char g_migrate[4096];   // 2.32: folder to put in the app as BSMigrate/ (moving Snowstore to a certificate); "" = none
void bscert_set_migrate_dir(const char *dir) { snprintf(g_migrate, sizeof g_migrate, "%s", dir ? dir : ""); }
static __thread plist_t g_keep[64]; static __thread int g_nkeep;   // entitlements handed to the signer, freed after it

// Patched into BSCerts' copy of sl_flow.c (tools/patch_core.sh): the Apple ID path strips PlugIns/Extensions to save
// App IDs on free accounts. A certificate has no such limit, and stripping them broke apps that need their extension
// (LocalDevVPN's packet tunnel, widgets, share extensions...), so they're kept and signed.
int bscert_strip_extensions(void) { return g_signer ? 0 : 1; }

static int ends(const char *s, const char *e) { size_t a = strlen(s), b = strlen(e); return a >= b && !strcmp(s + a - b, e); }
static plist_t read_plist(const char *p) { sl_buf b = {0}; if (sl_read_file(p, &b)) return NULL; plist_t r = sl_plist_parse(b.p, b.n); sl_buf_free(&b); return r; }

// Patched into BSCerts' copy of sl_sign.c's walk(): entitlements for each nested bundle it signs (inner first). App
// extensions get what they ask for, limited to what the profile grants, with their own application-identifier.
plist_t bscert_nested_ents(const char *dir) {
  if (!g_signer || !ends(dir, ".appex")) return NULL;
  char ip[4200]; snprintf(ip, sizeof ip, "%s/Info.plist", dir);
  plist_t info = read_plist(ip); if (!info) return NULL;
  const char *bid = sl_dict_str(info, "CFBundleIdentifier"), *exe = sl_dict_str(info, "CFBundleExecutable");
  plist_t req = NULL;
  if (exe) { char ep[4400]; snprintf(ep, sizeof ep, "%s/%s", dir, exe); sl_buf b = {0};
    if (!sl_read_file(ep, &b)) req = bscert_macho_entitlements(b.p, b.n); sl_buf_free(&b); }
  plist_t prof = bscert_profile_plist(g_signer->profile, g_signer->profile_len);
  char dropped[1024]; plist_t ents = bscert_appex_entitlements(req, prof ? plist_dict_get_item(prof, "Entitlements") : NULL, bid ? bid : "", dropped, sizeof dropped);
  const char *nm = strrchr(dir, '/') ? strrchr(dir, '/') + 1 : dir;
  if (ents && dropped[0]) sl_log("%s asks for %s, which this certificate's profile doesn't include (left out)", nm, dropped);
  plist_t ne = ents ? plist_dict_get_item(ents, "com.apple.developer.networking.networkextension") : NULL;
  if (ne && plist_get_node_type(ne) == PLIST_ARRAY) { char v[512] = "";
    for (uint32_t i = 0; i < plist_array_get_size(ne); i++) { plist_t x = plist_array_get_item(ne, i);
      if (plist_get_node_type(x) == PLIST_STRING) { size_t l = strlen(v); snprintf(v + l, sizeof v - l, "%s%s", l ? ", " : "", plist_get_string_ptr(x, NULL)); } }
    sl_log("%s: Network Extension entitlement %s", nm, v); }
  if (req) plist_free(req); if (prof) plist_free(prof); plist_free(info);
  if (ents && g_nkeep < 64) g_keep[g_nkeep++] = ents; else if (ents) { plist_free(ents); ents = NULL; }
  return ents;
}

// Before signing: give each app extension a bundle ID under the app's new one (iOS requires that prefix, and apps such
// as LocalDevVPN look their extension up as Bundle.main.bundleIdentifier + ".TunnelProv"), embed the profile in it,
// and drop Watch apps (they'd need their own companion wiring).
static void prepare_nested(const char *app, const char *old_main, const char *new_main) {
  char p[4400];
  const char *rm[] = {"Watch", "com.apple.WatchPlaceholder", NULL};
  for (int i = 0; rm[i]; i++) { snprintf(p, sizeof p, "%s/%s", app, rm[i]); if (!access(p, F_OK)) { sl_rmrf(p); sl_log("Removed %s (Watch apps aren't signed)", rm[i]); } }
  const char *dirs[] = {"PlugIns", "Extensions", NULL};
  for (int i = 0; dirs[i]; i++) {
    char dp[4400]; snprintf(dp, sizeof dp, "%s/%s", app, dirs[i]);
    DIR *d = opendir(dp); if (!d) continue; struct dirent *e;
    while ((e = readdir(d))) {
      if (!ends(e->d_name, ".appex")) continue;
      char ax[4400], ip[4600], pp[4600]; snprintf(ax, sizeof ax, "%s/%s", dp, e->d_name);
      snprintf(ip, sizeof ip, "%s/Info.plist", ax); snprintf(pp, sizeof pp, "%s/embedded.mobileprovision", ax);
      plist_t info = read_plist(ip); if (!info) continue;
      const char *cur = sl_dict_str(info, "CFBundleIdentifier"); char nb[700]; int changed = 0;
      bscert_nested_bundle_id(old_main, new_main, cur, nb, sizeof nb);
      if (!cur || strcmp(cur, nb)) {
        sl_log("Extension %s: %s -> %s", e->d_name, cur ? cur : "(none)", nb);
        plist_dict_set_item(info, "CFBundleIdentifier", plist_new_string(nb));
        uint32_t l; char *x = sl_plist_xml(info, &l); unlink(ip); sl_write_file(ip, x, l); free(x); changed = 1;
      }
      sl_buf cur_p = {0}; int same = !access(pp, R_OK) && !sl_read_file(pp, &cur_p) && cur_p.n == g_signer->profile_len && !memcmp(cur_p.p, g_signer->profile, cur_p.n);
      sl_buf_free(&cur_p);
      if (!same) { unlink(pp); sl_write_file(pp, g_signer->profile, g_signer->profile_len); changed = 1; }
      if (changed) { char cs[4600]; snprintf(cs, sizeof cs, "%s/_CodeSignature", ax); sl_rmrf(cs); }   // never reuse a stale seal
      plist_free(info);
    }
    closedir(d);
  }
}
static void prepare_app(const char *bundle_id) {
  if (!g_cache[0]) return;
  char pl[4200]; snprintf(pl, sizeof pl, "%s/Payload", g_cache);
  DIR *d = opendir(pl); if (!d) return; struct dirent *e; char app[4400] = "";
  while ((e = readdir(d))) if (ends(e->d_name, ".app")) { snprintf(app, sizeof app, "%s/%s", pl, e->d_name); break; }
  closedir(d); if (!app[0]) return;
  char op[4200], obid[600] = ""; snprintf(op, sizeof op, "%s/original_bundle_id", g_cache); sl_buf ob = {0};
  if (!sl_read_file(op, &ob) && ob.n && ob.n < sizeof obid) { memcpy(obid, ob.p, ob.n); obid[ob.n] = 0; }
  sl_buf_free(&ob);
  prepare_nested(app, obid, bundle_id);
  char mg[4600]; snprintf(mg, sizeof mg, "%s/BSMigrate", app); sl_rmrf(mg);   // never carry an old migration along
  if (g_migrate[0]) { if (sl_copy_tree(g_migrate, mg)) sl_log("Couldn't add the migration data"); else sl_log("Added Snowstore's data for the move"); }
}

int sl_dev_profile(sl_dev *d, const char *bundle_id, const char *name, sl_buf *profile) {
  (void)d; (void)name;
  if (!g_signer) return sl_fail("no certificate selected");
  bscert_profile p; char err[256];
  if (bscert_profile_parse(g_signer->profile, g_signer->profile_len, &p, err, sizeof err)) return sl_fail("%s", err);
  if (p.wildcard && !bscert_appid_matches(p.app_id, bundle_id))   // explicit App ID: entitlements are used as-is, any bundle ID
    return sl_fail("the certificate's provisioning profile is for %s, so it can't sign %s", p.app_id, bundle_id);
  snprintf(g_bid, sizeof g_bid, "%s", bundle_id);
  prepare_app(bundle_id);
  sl_buf_put(profile, g_signer->profile, g_signer->profile_len);
  sl_log("Using provisioning profile \"%s\" (%s, %s)", p.name, p.kind, p.app_id);
  return 0;
}
plist_t sl_profile_decode(const uint8_t *p, size_t n) {
  plist_t d = bscert_profile_plist(p, n);
  if (d && g_bid[0]) bscert_patch_entitlements(plist_dict_get_item(d, "Entitlements"), g_bid);
  return d;
}
int64_t sl_profile_expiry(const uint8_t *p, size_t n) {
  bscert_profile pr; char err[64]; return bscert_profile_parse(p, n, &pr, err, sizeof err) ? 0 : pr.expires;
}
// sl_flow.c's Apple ID sign-in path is never used here
int sl_login(const char *email, const char *password, const char *anisette_url, sl_2fa_fn twofa, void *twofa_ctx, sl_session *out) {
  (void)email; (void)password; (void)anisette_url; (void)twofa; (void)twofa_ctx; (void)out; return sl_fail("Apple ID sign-in isn't available here");
}
int sl_dev_open(sl_dev *d, sl_session *s, const char *anisette_url) { (void)d; (void)s; (void)anisette_url; return sl_fail("Apple ID sign-in isn't available here"); }

int bscert_install_cached(const bscert_signer *s, sl_device *dev, const char *src, const char *cache, const char *forced_bid,
                          sl_progress_fn prog, void *ctx, char *out_bid, size_t obn, char *out_name, size_t onn,
                          char *out_ver, size_t ovn, int64_t *expiry) {
  sl_dev d; memset(&d, 0, sizeof d);
  snprintf(d.team_id, sizeof d.team_id, "%s", s->team_id ? s->team_id : "");
  snprintf(d.team_name, sizeof d.team_name, "%s", s->team_name ? s->team_name : "");
  g_signer = s; g_bid[0] = 0; snprintf(g_cache, sizeof g_cache, "%s", cache ? cache : ""); g_nkeep = 0;
  int r = sl_flow_install_cached(dev, &d, s->id, src, cache, forced_bid, prog, ctx, out_bid, obn, out_name, onn, out_ver, ovn, expiry);
  g_signer = NULL; g_bid[0] = 0; g_cache[0] = 0;
  for (int i = 0; i < g_nkeep; i++) plist_free(g_keep[i]); g_nkeep = 0;
  return r;
}
