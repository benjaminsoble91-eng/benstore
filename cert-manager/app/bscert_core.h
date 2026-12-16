// Snowstore cert manager: the C side (Linux-testable). Reads a .p12 (password check, certificate, private key),
// a .mobileprovision (team, expiry, devices, certificates, App ID) and a .zip that carries them.
// Uses only what Benstore's core already links: mbedtls, libplist, miniz.
#ifndef BSCERT_CORE_H
#define BSCERT_CORE_H
#include <stddef.h>
#include <stdint.h>
#include <plist/plist.h>

#define BSCERT_OK 0
#define BSCERT_ERR -1
#define BSCERT_BAD_PASSWORD -2

typedef struct {
  char cn[256], ou[64], org[256], serial[80];
  int64_t not_before, not_after;     // unix seconds
} bscert_info;

typedef struct {
  uint8_t *cert_der; size_t cert_len; // the certificate that goes with the private key
  char *key_pem;                      // private key, PEM (what Benstore's signer takes); malloc'd
  bscert_info info;
  int n_certs;                        // certificates found in the file (leaf + any intermediates)
} bscert_p12;

// Opens a .p12. hint: certificate DER from another reader (iOS SecPKCS12Import) for files whose certificate bag
// uses a cipher mbedtls lacks (RC2); may be NULL. Returns BSCERT_OK, BSCERT_BAD_PASSWORD or BSCERT_ERR (err says why).
int bscert_p12_open(const uint8_t *p12, size_t n, const char *password, const uint8_t *hint, size_t hint_len,
                    bscert_p12 *out, char *err, size_t errn);
// Just the password: checks the file's MAC. 1 = right, 0 = wrong, -1 = can't tell (no MAC / unreadable).
int bscert_p12_password_ok(const uint8_t *p12, size_t n, const char *password);
void bscert_p12_free(bscert_p12 *p);
int bscert_cert_info(const uint8_t *der, size_t n, bscert_info *out);

typedef struct {
  char name[256], uuid[64], team[32], team_name[256], app_id[512], app_id_name[256], kind[32];
  int64_t created, expires;
  int wildcard, all_devices, n_devices, n_certs, get_task_allow;
} bscert_profile;
plist_t bscert_profile_plist(const uint8_t *p, size_t n);    // the plist inside the CMS envelope; NULL if none
int bscert_profile_parse(const uint8_t *p, size_t n, bscert_profile *out, char *err, size_t errn);
int bscert_profile_has_cert(const uint8_t *p, size_t n, const uint8_t *der, size_t der_len);   // 1/0
int bscert_profile_has_device(const uint8_t *p, size_t n, const char *udid);                  // 1/0 (1 for all-devices profiles)
// App ID pattern ("TEAMID.*", "TEAMID.com.foo.*", "TEAMID.com.foo.bar") vs. a bundle ID: 1 if the profile covers it.
int bscert_appid_matches(const char *app_id, const char *bundle_id);
// Wildcard profiles: application-identifier and keychain-access-groups "TEAMID.*" -> "TEAMID.<bundle_id>" (in place).
void bscert_patch_entitlements(plist_t ents, const char *bundle_id);

typedef struct {
  char p12[1024], profile[1024];      // extracted paths ("" if none)
  int n_p12, n_profiles, is_app;      // is_app: the zip has Payload/<x>.app (an IPA, not certificates)
  char passwords[8][128]; int n_passwords;   // candidates read from .txt files in the zip
} bscert_zip;
int bscert_zip_scan(const char *zip_path, const char *out_dir, bscert_zip *out, char *err, size_t errn);
// Password candidates from a text file ("Password: abc", "pass = abc", or a line that is just the password).
// Bundle ID for a NEW app signed with a profile whose App ID is app_id ("TEAM.*", "TEAM.com.x.*" or explicit "TEAM.com.x.y").
// Never one in taken[] (bundle IDs of apps Snowstore already has): iOS replaces an installed app that has the same bundle ID,
// so reusing one would silently replace that app. Wildcard: original ID + ".TEAM" (like the Apple ID path), then
// ".copy2", ".copy3"... before the team suffix if that's taken. An explicit (single) App ID is named the same way: its
// entitlements are signed in unchanged, so the bundle ID doesn't have to equal it. Prefix wildcard: prefix + original ID.
// Returns 0 (out set) or -1 = no free ID.
int bscert_pick_bundle_id(const char *app_id, const char *team, const char *obid, const char *const *taken, int ntaken, char *out, size_t n);
// Is a file that should be an IPA really a zip? head = its first bytes, tail = its last (up to 66 KB), size = file size.
// 0 = looks like a zip (has an end-of-central-directory record). 1 = not installable; why = what it actually is
// (web page, JSON error, Git LFS pointer, .deb tweak, bare Mach-O, cut-off download, ...).
int bscert_sniff_ipa(const uint8_t *head, size_t hn, const uint8_t *tail, size_t tn, long long size, char *why, size_t wn);
int bscert_password_candidates(const char *text, size_t n, char out[][128], int max);

// ---- app extensions (2.30) ----
// Entitlements a Mach-O (thin or fat) was signed with (the fake-signed IPA's request); NULL if none. Caller frees.
plist_t bscert_macho_entitlements(const uint8_t *b, size_t n);
// Entitlements for an app extension: what the extension asks for (requested), limited to what the profile grants
// (array values intersected, so networkextension = [packet-tunnel-provider] stays exactly that), plus
// application-identifier (wildcard filled in with bid), team-identifier and get-task-allow from the profile.
// requested NULL = the whole profile (like the main app). dropped: what the profile doesn't grant (for the log). Caller frees.
plist_t bscert_appex_entitlements(plist_t requested, plist_t profile_ents, const char *bid, char *dropped, size_t dn);
// New bundle ID of an extension when the app goes from old_main to new_main: "<old_main>.X" -> "<new_main>.X"
// (apps such as LocalDevVPN find their extension as Bundle.main.bundleIdentifier + ".TunnelProv"); others -> "<new_main>.<last part>".
void bscert_nested_bundle_id(const char *old_main, const char *new_main, const char *cur, char *out, size_t n);

// ---- 2.32: Snowstore's data folder in two zips (mode 0: everything except app caches = Apps/<dir>/; mode 1: only the caches) ----
int bscert_zip_tree(const char *root, const char *out, int mode, long long *bytes);
int bscert_unzip_tree(const char *zip, const char *dest);   // into dest (overwrites; entries with .. are skipped)

#endif
