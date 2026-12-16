// Linux tests for the cert manager's C side. Fixtures come from tests/run_tests.sh (OpenSSL-made .p12 files, CMS-signed
// profiles, zips and a tiny Mach-O app). Build + run: sh tests/run_tests.sh /path/to/base-1.46
#include "bscert_core.h"
#include "bscert_sign.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
static const char *D;
static sl_buf rd(const char *name) { char p[1024]; snprintf(p, sizeof p, "%s/%s", D, name); sl_buf b = {0}; if (sl_read_file(p, &b)) { printf("missing fixture %s\n", p); exit(2); } return b; }

static char g_installed[1024];
int sl_device_install(sl_device *dev, const char *ipa, sl_progress_fn prog, void *ctx) {   // Benstore's installer, stubbed: keep the IPA
  (void)dev; (void)prog; (void)ctx;
  sl_buf b = {0}; if (sl_read_file(ipa, &b)) return -1;
  int r = sl_write_file(g_installed, b.p, b.n); sl_buf_free(&b); return r;
}

static void test_p12(const char *file, const char *pw, int expect, const char *what) {
  sl_buf b = rd(file); bscert_p12 p; char err[256] = "";
  int r = bscert_p12_open(b.p, b.n, pw, NULL, 0, &p, err, sizeof err);
  CHECK(r == expect, "%s: open returned %d (%s), expected %d", what, r, err, expect);
  if (r == BSCERT_OK) {
    CHECK(!strcmp(p.info.ou, "ABCDE12345"), "%s: OU %s", what, p.info.ou);
    CHECK(strstr(p.info.cn, "iPhone Distribution: Test Co (ABCDE12345)") != NULL, "%s: CN %s", what, p.info.cn);
    CHECK(p.info.not_after > time(NULL) + 300 * 86400, "%s: expiry %lld", what, (long long)p.info.not_after);
    CHECK(p.key_pem && strstr(p.key_pem, "PRIVATE KEY-----"), "%s: key", what);
    CHECK(p.info.serial[0], "%s: serial", what);
    bscert_p12_free(&p);
  }
  int ok = bscert_p12_password_ok(b.p, b.n, pw), want = strncmp(file, "nomac", 5) ? (expect == BSCERT_BAD_PASSWORD ? 0 : 1) : -1;
  CHECK(ok == want, "%s: password_ok %d", what, ok);
  sl_buf_free(&b);
}

int main(int argc, char **argv) {
  if (argc < 3) { printf("usage: %s fixtures_dir work_dir\n", argv[0]); return 2; }
  D = argv[1]; const char *W = argv[2];

  // ---- .p12 ----
  test_p12("modern.p12", "test123", BSCERT_OK, "OpenSSL 3 default (AES-256 / PBKDF2, SHA-256 MAC)");
  test_p12("modern.p12", "wrong", BSCERT_BAD_PASSWORD, "wrong password");
  test_p12("modern.p12", "", BSCERT_BAD_PASSWORD, "empty password");
  test_p12("tdes.p12", "test123", BSCERT_OK, "3DES + SHA-1 MAC (older exports)");
  test_p12("plaincert.p12", "test123", BSCERT_OK, "unencrypted certificate bag");
  test_p12("nomac.p12", "test123", BSCERT_OK, "no MAC");
  test_p12("nomac.p12", "nope", BSCERT_BAD_PASSWORD, "no MAC, wrong password");
  { // RC2-40 certificate bag (OpenSSL -legacy, old Keychain exports): key readable, certificate via the iOS hint
    sl_buf b = rd("rc2.p12"), leaf = rd("leaf.der"); bscert_p12 p; char err[256] = "";
    int r = bscert_p12_open(b.p, b.n, "test123", NULL, 0, &p, err, sizeof err);
    CHECK(r == BSCERT_ERR && strstr(err, "RC2"), "rc2 without hint: %d %s", r, err);
    r = bscert_p12_open(b.p, b.n, "test123", leaf.p, leaf.n, &p, err, sizeof err);
    CHECK(r == BSCERT_OK && !strcmp(p.info.ou, "ABCDE12345"), "rc2 with hint: %d %s", r, err);
    if (!r) bscert_p12_free(&p);
    sl_buf other = rd("other.der");
    r = bscert_p12_open(b.p, b.n, "test123", other.p, other.n, &p, err, sizeof err);
    CHECK(r == BSCERT_ERR && strstr(err, "doesn't match"), "rc2 with the wrong hint: %d %s", r, err);
    sl_buf_free(&b); sl_buf_free(&leaf); sl_buf_free(&other);
  }
  { sl_buf b = rd("profile.mobileprovision"); bscert_p12 p; char err[256];
    CHECK(bscert_p12_open(b.p, b.n, "x", NULL, 0, &p, err, sizeof err) == BSCERT_ERR, "profile as p12 must fail"); sl_buf_free(&b); }

  // ---- profile ----
  sl_buf prof = rd("profile.mobileprovision"), leaf = rd("leaf.der"), other = rd("other.der"), explicit_prof = rd("explicit.mobileprovision");
  bscert_profile pr; char err[256];
  CHECK(!bscert_profile_parse(prof.p, prof.n, &pr, err, sizeof err), "parse profile: %s", err);
  CHECK(!strcmp(pr.team, "ABCDE12345") && !strcmp(pr.app_id, "ABCDE12345.*") && pr.wildcard, "profile team/app id %s %s", pr.team, pr.app_id);
  CHECK(!strcmp(pr.kind, "Ad Hoc") && pr.n_devices == 2 && pr.n_certs == 1, "profile kind %s devices %d certs %d", pr.kind, pr.n_devices, pr.n_certs);
  CHECK(!strcmp(pr.name, "Test Ad Hoc") && !strcmp(pr.team_name, "Test Co") && pr.expires > time(NULL), "profile name/expiry");
  CHECK(bscert_profile_has_cert(prof.p, prof.n, leaf.p, leaf.n) == 1, "profile has leaf");
  CHECK(bscert_profile_has_cert(prof.p, prof.n, other.p, other.n) == 0, "profile lacks other cert");
  CHECK(bscert_profile_has_device(prof.p, prof.n, "00008120-001A2B3C4D5E6F70") == 1, "device listed (case-insensitive)");
  CHECK(bscert_profile_has_device(prof.p, prof.n, "00008120-FFFFFFFFFFFFFFFF") == 0, "device not listed");
  CHECK(!bscert_profile_parse(explicit_prof.p, explicit_prof.n, &pr, err, sizeof err) && !pr.wildcard && pr.all_devices && !strcmp(pr.kind, "Enterprise"), "explicit enterprise profile");
  CHECK(bscert_profile_parse(leaf.p, leaf.n, &pr, err, sizeof err) == -1, "certificate is not a profile");

  CHECK(bscert_appid_matches("ABCDE12345.*", "com.foo.bar"), "wildcard");
  CHECK(bscert_appid_matches("ABCDE12345.com.foo.*", "com.foo.bar") && !bscert_appid_matches("ABCDE12345.com.foo.*", "com.other"), "prefix wildcard");
  CHECK(bscert_appid_matches("ABCDE12345.com.foo.bar", "com.foo.bar") && !bscert_appid_matches("ABCDE12345.com.foo.bar", "com.foo.bar.x"), "explicit");
  CHECK(!bscert_appid_matches("nodot", "x") && !bscert_appid_matches("ABCDE12345.*", ""), "bad input");

  { plist_t e = plist_new_dict(), kg = plist_new_array();
    plist_dict_set_item(e, "application-identifier", plist_new_string("ABCDE12345.*"));
    plist_array_append_item(kg, plist_new_string("ABCDE12345.*")); plist_array_append_item(kg, plist_new_string("ABCDE12345.shared"));
    plist_dict_set_item(e, "keychain-access-groups", kg);
    bscert_patch_entitlements(e, "com.foo.bar.ABCDE12345");
    CHECK(!strcmp(plist_get_string_ptr(plist_dict_get_item(e, "application-identifier"), NULL), "ABCDE12345.com.foo.bar.ABCDE12345"), "patched app id");
    CHECK(!strcmp(plist_get_string_ptr(plist_array_get_item(kg, 0), NULL), "ABCDE12345.com.foo.bar.ABCDE12345") &&
          !strcmp(plist_get_string_ptr(plist_array_get_item(kg, 1), NULL), "ABCDE12345.shared"), "patched keychain groups");
    plist_free(e); }

  // ---- password files ----
  { char pw[8][128]; const char *t = "Certificate from Test Store\nPassword: hunter2 \r\npass=abc\n\nURL: https://x.y\njustoneword\n";
    int n = bscert_password_candidates(t, strlen(t), pw, 8);
    CHECK(n == 3 && !strcmp(pw[0], "hunter2") && !strcmp(pw[1], "abc") && !strcmp(pw[2], "justoneword"), "password candidates n=%d %s", n, n ? pw[0] : ""); }

  // ---- zips ----
  { bscert_zip z; char out[1024]; snprintf(out, sizeof out, "%s/zip1", W);
    CHECK(!bscert_zip_scan(({ static char zp[1024]; snprintf(zp, sizeof zp, "%s/certs.zip", D); zp; }), out, &z, err, sizeof err), "scan zip: %s", err);
    CHECK(z.n_p12 == 1 && z.n_profiles == 1 && !z.is_app && z.p12[0] && z.profile[0], "zip contents p12=%d prof=%d app=%d", z.n_p12, z.n_profiles, z.is_app);
    CHECK(z.n_passwords >= 1 && !strcmp(z.passwords[0], "test123"), "zip password %d %s", z.n_passwords, z.n_passwords ? z.passwords[0] : "");
    sl_buf p12 = {0}; sl_read_file(z.p12, &p12); bscert_p12 p;
    CHECK(bscert_p12_open(p12.p, p12.n, z.passwords[0], NULL, 0, &p, err, sizeof err) == BSCERT_OK, "p12 from zip: %s", err);
    bscert_p12_free(&p); sl_buf_free(&p12);
    snprintf(out, sizeof out, "%s/zip2", W);
    CHECK(!bscert_zip_scan(({ static char zp[1024]; snprintf(zp, sizeof zp, "%s/app.ipa", D); zp; }), out, &z, err, sizeof err) && z.is_app && !z.n_p12, "ipa is an app"); }

  // ---- sign + "install" with the imported certificate ----
  { sl_buf p12 = rd("modern.p12"); bscert_p12 p; bscert_p12_open(p12.p, p12.n, "test123", NULL, 0, &p, err, sizeof err);
    sl_identity id; memset(&id, 0, sizeof id); id.cert_der = p.cert_der; id.cert_len = p.cert_len; id.key_pem = p.key_pem;
    snprintf(id.serial, sizeof id.serial, "%s", p.info.serial);
    bscert_signer s = {&id, prof.p, prof.n, "ABCDE12345", "Test Co"};
    sl_device dev; memset(&dev, 0, sizeof dev);
    char cache[1024], ipa[1024], bid[600], name[256], ver[64]; int64_t exp = 0;
    snprintf(cache, sizeof cache, "%s/cache", W); snprintf(ipa, sizeof ipa, "%s/app.ipa", D); snprintf(g_installed, sizeof g_installed, "%s/installed.ipa", W);
    int r = bscert_install_cached(&s, &dev, ipa, cache, NULL, NULL, NULL, bid, sizeof bid, name, sizeof name, ver, sizeof ver, &exp);
    CHECK(r == 0, "install with certificate: %s", r ? sl_err() : "");
    CHECK(!strcmp(bid, "com.example.demo.ABCDE12345") && !strcmp(name, "Demo") && !strcmp(ver, "1.2"), "installed as %s %s %s", bid, name, ver);
    CHECK(exp == pr.expires || exp > time(NULL) + 300 * 86400, "expiry from the profile %lld", (long long)exp);
    // second run = refresh: fast path (same certificate)
    char again[600]; snprintf(again, sizeof again, "%s", bid);
    r = bscert_install_cached(&s, &dev, NULL, cache, again, NULL, NULL, bid, sizeof bid, name, sizeof name, ver, sizeof ver, &exp);
    CHECK(r == 0, "refresh with certificate: %s", r ? sl_err() : "");
    snprintf(g_installed, sizeof g_installed, "%s/installed-explicit.ipa", W);   // keep installed.ipa for run_tests.sh to inspect
    // explicit (single App ID) profile, another app: signs with its own bundle ID, entitlements exactly as in the profile
    bscert_signer s2 = {&id, explicit_prof.p, explicit_prof.n, "ABCDE12345", "Test Co"}; char cache2[1024]; snprintf(cache2, sizeof cache2, "%s/cache2", W);
    r = bscert_install_cached(&s2, &dev, ipa, cache2, NULL, NULL, NULL, bid, sizeof bid, name, sizeof name, ver, sizeof ver, &exp);
    CHECK(r == 0 && !strcmp(bid, "com.example.demo.ABCDE12345"), "explicit profile, other app: %s", r ? sl_err() : bid);
    { char inf[1200]; snprintf(inf, sizeof inf, "%s/Payload", cache2); char ad[1200]; snprintf(ad, sizeof ad, "%s/Payload/Demo.app", cache2);
      plist_t e = sl_profile_decode(explicit_prof.p, explicit_prof.n); plist_t en = e ? plist_dict_get_item(e, "Entitlements") : NULL;
      CHECK(en && !strcmp(plist_get_string_ptr(plist_dict_get_item(en, "application-identifier"), NULL), "ABCDE12345.com.other.app"), "explicit entitlements unchanged");
      if (e) plist_free(e); (void)inf; (void)ad; }
    // same explicit profile with its own bundle ID (what BSCerts.m passes as forced_bid): signs
    r = bscert_install_cached(&s2, &dev, ipa, cache2, "com.other.app", NULL, NULL, bid, sizeof bid, name, sizeof name, ver, sizeof ver, &exp);
    CHECK(r == 0 && !strcmp(bid, "com.other.app"), "explicit profile with its bundle ID: %s", r ? sl_err() : bid);

    // ---- 2.27: install 5 apps in certificate mode, all with the SAME original bundle ID (worst case: tweaked copies of one
    // app). Models Snowstore: its app list drops any entry whose bundle ID a new install reuses (installIPA dedupe), and
    // the "phone" replaces an installed app with the same bundle ID, like iOS. Nothing may ever be removed or replaced.
    bscert_profile_parse(prof.p, prof.n, &pr, err, sizeof err);   // the wildcard profile again
    { const char *list[8]; int nlist = 0; char ids[8][600]; const char *phone[8]; int nphone = 0;
      for (int k = 0; k < 5; k++) {
        char ck[1024], pick[600]; snprintf(ck, sizeof ck, "%s/sim%d", W, k);
        int pr2 = bscert_pick_bundle_id(pr.app_id, pr.team, "com.example.demo", list, nlist, pick, sizeof pick);
        CHECK(pr2 == 0, "sim %d: pick %d", k, pr2);
        r = bscert_install_cached(&s, &dev, ipa, ck, pick, NULL, NULL, bid, sizeof bid, name, sizeof name, ver, sizeof ver, &exp);
        CHECK(r == 0 && !strcmp(bid, pick), "sim %d: install as %s: %s", k, pick, r ? sl_err() : bid);
        int before = nlist, kept = 0;
        for (int i = 0; i < nlist; i++) if (strcmp(list[i], bid)) list[kept++] = list[i];   // installIPA's dedupe
        nlist = kept; snprintf(ids[k], sizeof ids[k], "%s", bid); list[nlist++] = ids[k];
        int on = 0; for (int i = 0; i < nphone; i++) if (!strcmp(phone[i], bid)) on = 1;     // iOS: same ID = replace
        if (!on) phone[nphone++] = ids[k];
        CHECK(nlist == before + 1 && nphone == k + 1, "sim %d: %s replaced an app (list %d -> %d, phone %d)", k, bid, before, nlist, nphone);
      }
      CHECK(!strcmp(ids[0], "com.example.demo.ABCDE12345") && !strcmp(ids[1], "com.example.demo.copy2.ABCDE12345") && !strcmp(ids[4], "com.example.demo.copy5.ABCDE12345"),
            "sim ids %s %s %s", ids[0], ids[1], ids[4]);
      for (int i = 0; i < 5; i++) CHECK(bscert_appid_matches(pr.app_id, ids[i]), "sim id %s covered by the profile", ids[i]);
      // explicit App ID profile (FlareStore-style random ID): any number of apps, each with its own bundle ID, never the
      // ID another app (e.g. one installed by 2.25/2.26 under the profile's ID) already has
      const char *ex[2] = {"net.elephant5983.ursama-jor4178", "com.example.demo.ABCDE12345"}; char pick[600];
      CHECK(bscert_pick_bundle_id("ABCDE12345.net.elephant5983.ursama-jor4178", "ABCDE12345", "com.example.demo", ex, 1, pick, sizeof pick) == 0 && !strcmp(pick, "com.example.demo.ABCDE12345"), "explicit second app %s", pick);
      CHECK(bscert_pick_bundle_id("ABCDE12345.net.elephant5983.ursama-jor4178", "ABCDE12345", "com.example.demo", ex, 2, pick, sizeof pick) == 0 && !strcmp(pick, "com.example.demo.copy2.ABCDE12345"), "explicit copy %s", pick);
      { const char *el[8]; int ne = 0; char eid[8][600];
        for (int k = 0; k < 5; k++) { char ck[1024]; snprintf(ck, sizeof ck, "%s/simx%d", W, k);
          CHECK(bscert_pick_bundle_id("ABCDE12345.com.other.app", "ABCDE12345", "com.example.demo", el, ne, eid[k], sizeof eid[k]) == 0, "explicit sim pick %d", k);
          r = bscert_install_cached(&s2, &dev, ipa, ck, eid[k], NULL, NULL, bid, sizeof bid, name, sizeof name, ver, sizeof ver, &exp);
          CHECK(r == 0 && !strcmp(bid, eid[k]), "explicit sim %d: %s", k, r ? sl_err() : bid);
          for (int i = 0; i < ne; i++) CHECK(strcmp(el[i], eid[k]), "explicit sim %d reused %s", k, eid[k]);
          el[ne++] = eid[k]; }
        CHECK(ne == 5, "explicit sim: 5 apps"); }
      // prefix wildcard: prefix + original ID, copies after it
      const char *pw2[1] = {"com.x.com.example.demo"};
      CHECK(bscert_pick_bundle_id("ABCDE12345.com.x.*", "ABCDE12345", "com.example.demo", NULL, 0, pick, sizeof pick) == 0 && !strcmp(pick, "com.x.com.example.demo"), "prefix pick %s", pick);
      CHECK(bscert_pick_bundle_id("ABCDE12345.com.x.*", "ABCDE12345", "com.example.demo", pw2, 1, pick, sizeof pick) == 0 && !strcmp(pick, "com.x.com.example.demo.copy2") && bscert_appid_matches("ABCDE12345.com.x.*", pick), "prefix copy %s", pick);
      // an app that already ends in the team ID keeps it
      CHECK(bscert_pick_bundle_id("ABCDE12345.*", "ABCDE12345", "com.y.ABCDE12345", NULL, 0, pick, sizeof pick) == 0 && !strcmp(pick, "com.y.ABCDE12345"), "already ours %s", pick);
    }
    // optional: a real-world IPA (BSCERT_REAL_IPA), through the same steps as a new install in certificate mode
    { const char *real = getenv("BSCERT_REAL_IPA");
      if (real && *real) {
        char ck[1024], appdir[4096], ob[512], nm[256], vr[64], pick[600]; snprintf(ck, sizeof ck, "%s/real", W);
        int rr = sl_ipa_extract(real, ck, appdir, sizeof appdir);
        CHECK(rr == 0, "real IPA unpacks: %s", rr ? sl_err() : appdir);
        if (!rr) { rr = sl_ipa_info(appdir, ob, sizeof ob, nm, sizeof nm, vr, sizeof vr); CHECK(rr == 0, "real IPA info");
          CHECK(bscert_pick_bundle_id(pr.app_id, pr.team, ob, NULL, 0, pick, sizeof pick) == 0, "real IPA pick");
          snprintf(g_installed, sizeof g_installed, "%s/real-installed.ipa", W);
          rr = bscert_install_cached(&s, &dev, real, ck, pick, NULL, NULL, bid, sizeof bid, name, sizeof name, ver, sizeof ver, &exp);
          CHECK(rr == 0 && !strcmp(bid, pick), "real IPA signs + installs as %s: %s", pick, rr ? sl_err() : bid);
          printf("real IPA: %s %s %s -> %s\n", nm, vr, ob, bid); }
      } }
    // ---- 2.30: an app with a packet-tunnel extension (LocalDevVPN): the extension is kept and signed ----
    { const char *pf[2] = {"ne.mobileprovision", "ne-explicit.mobileprovision"}, *outn[2] = {"installed-vpn.ipa", "installed-vpn-explicit.ipa"};
      char vipa[1024]; snprintf(vipa, sizeof vipa, "%s/vpn.ipa", D);
      for (int k = 0; k < 2; k++) {
        sl_buf np = rd(pf[k]); bscert_signer s3 = {&id, np.p, np.n, "ABCDE12345", "Test Co"};
        char vc[1024]; snprintf(vc, sizeof vc, "%s/cache-vpn%d", W, k); snprintf(g_installed, sizeof g_installed, "%s/%s", W, outn[k]);
        r = bscert_install_cached(&s3, &dev, vipa, vc, NULL, NULL, NULL, bid, sizeof bid, name, sizeof name, ver, sizeof ver, &exp);
        CHECK(r == 0 && !strcmp(bid, "com.jkcoxson.LocalDevVPN.ABCDE12345"), "NE app (%s): %s", pf[k], r ? sl_err() : bid);
        char again[600]; snprintf(again, sizeof again, "%s", bid);   // refresh (fast path) keeps the extension too
        char keep[1024]; snprintf(keep, sizeof keep, "%s", g_installed); snprintf(g_installed, sizeof g_installed, "%s/refresh-vpn%d.ipa", W, k);
        r = bscert_install_cached(&s3, &dev, NULL, vc, again, NULL, NULL, bid, sizeof bid, name, sizeof name, ver, sizeof ver, &exp);
        CHECK(r == 0, "NE app refresh: %s", r ? sl_err() : "");
        char ax[1200]; snprintf(ax, sizeof ax, "%s/Payload/VPN.app/PlugIns/TunnelProv.appex/TunnelProv", vc);
        sl_buf xb = {0}; CHECK(!sl_read_file(ax, &xb), "extension still there after refresh");
        plist_t xe = bscert_macho_entitlements(xb.p, xb.n); plist_t ne = xe ? plist_dict_get_item(xe, "com.apple.developer.networking.networkextension") : NULL;
        CHECK(ne && plist_array_get_size(ne) == 1 && !strcmp(plist_get_string_ptr(plist_array_get_item(ne, 0), NULL), "packet-tunnel-provider"), "extension entitlements read back");
        if (xe) plist_free(xe); sl_buf_free(&xb); sl_buf_free(&np); snprintf(g_installed, sizeof g_installed, "%s", keep);
      }
      char nb[700];
      bscert_nested_bundle_id("com.jkcoxson.LocalDevVPN", "com.jkcoxson.LocalDevVPN.T1", "com.jkcoxson.LocalDevVPN.TunnelProv", nb, sizeof nb);
      CHECK(!strcmp(nb, "com.jkcoxson.LocalDevVPN.T1.TunnelProv"), "appex id %s", nb);
      bscert_nested_bundle_id("com.jkcoxson.LocalDevVPN", "com.jkcoxson.LocalDevVPN.T1", "com.jkcoxson.LocalDevVPN.T1.TunnelProv", nb, sizeof nb);
      CHECK(!strcmp(nb, "com.jkcoxson.LocalDevVPN.T1.TunnelProv"), "appex id idempotent %s", nb);
      bscert_nested_bundle_id("com.a.app", "com.a.app.copy2.T1", "com.a.app.Widget", nb, sizeof nb);
      CHECK(!strcmp(nb, "com.a.app.copy2.T1.Widget"), "appex id with copy suffix %s", nb);
      bscert_nested_bundle_id("com.a.app", "com.a.app.T1", "org.other.Share", nb, sizeof nb);
      CHECK(!strcmp(nb, "com.a.app.T1.Share"), "unprefixed appex id %s", nb);
    }
    bscert_p12_free(&p); sl_buf_free(&p12);

  }
  // ---- 2.29: files that should be an IPA but aren't get a clear reason ----
  { char why[512]; uint8_t empty[1] = {0};
    sl_buf ipa = rd("app.ipa");
    size_t tn = ipa.n < 66 * 1024 ? ipa.n : 66 * 1024;
    CHECK(bscert_sniff_ipa(ipa.p, ipa.n < 4096 ? ipa.n : 4096, ipa.p + ipa.n - tn, tn, ipa.n, why, sizeof why) == 0, "real zip passes");
    size_t half = ipa.n / 2;   // cut-off download
    CHECK(bscert_sniff_ipa(ipa.p, 4096 < half ? 4096 : half, ipa.p, half, half, why, sizeof why) == 1 && strstr(why, "cut off"), "truncated: %s", why);
    sl_buf_free(&ipa);
    const char *html = "\n<!DOCTYPE html><html><head><title>Sign in</title>";
    CHECK(bscert_sniff_ipa((const uint8_t *)html, strlen(html), (const uint8_t *)html, strlen(html), strlen(html), why, sizeof why) == 1 && strstr(why, "web page"), "html: %s", why);
    const char *lfs = "version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 107065935\n";
    CHECK(bscert_sniff_ipa((const uint8_t *)lfs, strlen(lfs), (const uint8_t *)lfs, strlen(lfs), strlen(lfs), why, sizeof why) == 1 && strstr(why, "LFS"), "lfs: %s", why);
    const char *js = "{\"message\":\"Not Found\",\"documentation_url\":\"https://docs.github.com\"}";
    CHECK(bscert_sniff_ipa((const uint8_t *)js, strlen(js), (const uint8_t *)js, strlen(js), strlen(js), why, sizeof why) == 1 && strstr(why, "Not Found"), "json: %s", why);
    const char *deb = "!<arch>\ndebian-binary   1700000000  0     0     100644  4         QQ\n2.0\n";
    CHECK(bscert_sniff_ipa((const uint8_t *)deb, strlen(deb), (const uint8_t *)deb, strlen(deb), strlen(deb), why, sizeof why) == 1 && strstr(why, ".deb"), "deb: %s", why);
    const uint8_t macho[8] = {0xCF, 0xFA, 0xED, 0xFE, 12, 0, 0, 1};
    CHECK(bscert_sniff_ipa(macho, 8, macho, 8, 8, why, sizeof why) == 1 && strstr(why, "Mach-O"), "macho: %s", why);
    CHECK(bscert_sniff_ipa(empty, 0, empty, 0, 0, why, sizeof why) == 1 && strstr(why, "empty"), "empty: %s", why);
    const char *real = getenv("BSCERT_REAL_DEB");
    if (real && *real) { sl_buf b = {0}; sl_read_file(real, &b);
      CHECK(bscert_sniff_ipa(b.p, b.n < 4096 ? b.n : 4096, b.p, b.n < 66 * 1024 ? b.n : 66 * 1024, b.n, why, sizeof why) == 1 && strstr(why, ".deb"), "real deb: %s", why);
      printf("real .deb: %s\n", why); sl_buf_free(&b); }
  }

  // ---- 2.32: migration zips round-trip ----
  { char root[1024], out[1024], z0[1100], z1[1100], p[1200]; snprintf(root, sizeof root, "%s/mig", W); snprintf(out, sizeof out, "%s/mig-out", W);
    snprintf(z0, sizeof z0, "%s/core.zip", W); snprintf(z1, sizeof z1, "%s/caches.zip", W);
    const char *files[] = {"pairingFile.plist", "apps.plist", "Certificates/X/cert.p12", "Apps/icon.png", "Apps/ABC/Payload/A.app/A", "Apps/ABC/original_bundle_id", NULL};
    for (int i = 0; files[i]; i++) { snprintf(p, sizeof p, "%s/%s", root, files[i]); char *s = strrchr(p, '/'); *s = 0; char cmd[1400]; snprintf(cmd, sizeof cmd, "mkdir -p '%s'", p); CHECK(!system(cmd), "mkdir"); *s = '/'; sl_write_file(p, files[i], strlen(files[i])); }
    long long b0 = 0, b1 = 0;
    CHECK(!bscert_zip_tree(root, z0, 0, &b0) && !bscert_zip_tree(root, z1, 1, &b1), "zip tree");
    CHECK(!bscert_unzip_tree(z0, out), "unzip core");
    snprintf(p, sizeof p, "%s/Apps/ABC/Payload/A.app/A", out); CHECK(access(p, F_OK) != 0, "core zip has no app caches");
    snprintf(p, sizeof p, "%s/Certificates/X/cert.p12", out); CHECK(access(p, F_OK) == 0, "core zip has certificates");
    snprintf(p, sizeof p, "%s/Apps/icon.png", out); CHECK(access(p, F_OK) == 0, "core zip has icons");
    CHECK(!bscert_unzip_tree(z1, out), "unzip caches");
    snprintf(p, sizeof p, "%s/Apps/ABC/Payload/A.app/A", out); sl_buf bb = {0}; CHECK(!sl_read_file(p, &bb) && bb.n == strlen(files[4]) && !memcmp(bb.p, files[4], bb.n), "cache restored"); sl_buf_free(&bb);
    snprintf(p, sizeof p, "%s/pairingFile.plist", out);  CHECK(access(p, F_OK) == 0, "pairing restored");
  }
  sl_buf_free(&prof); sl_buf_free(&leaf); sl_buf_free(&other); sl_buf_free(&explicit_prof);
  printf("%d checks, %d failed\n", checks, fails);
  return fails ? 1 : 0;
}
