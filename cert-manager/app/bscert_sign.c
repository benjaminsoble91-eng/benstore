// See bscert_sign.h.
#include "bscert_sign.h"
#include "bscert_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static __thread const bscert_signer *g_signer;
static __thread char g_bid[600];

int sl_dev_profile(sl_dev *d, const char *bundle_id, const char *name, sl_buf *profile) {
  (void)d; (void)name;
  if (!g_signer) return sl_fail("no certificate selected");
  bscert_profile p; char err[256];
  if (bscert_profile_parse(g_signer->profile, g_signer->profile_len, &p, err, sizeof err)) return sl_fail("%s", err);
  if (p.wildcard && !bscert_appid_matches(p.app_id, bundle_id))   // explicit App ID: entitlements are used as-is, any bundle ID
    return sl_fail("the certificate's provisioning profile is for %s, so it can't sign %s", p.app_id, bundle_id);
  snprintf(g_bid, sizeof g_bid, "%s", bundle_id);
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
  g_signer = s; g_bid[0] = 0;
  int r = sl_flow_install_cached(dev, &d, s->id, src, cache, forced_bid, prog, ctx, out_bid, obn, out_name, onn, out_ver, ovn, expiry);
  g_signer = NULL; g_bid[0] = 0;
  return r;
}
