// Snowstore cert manager: sign + install with an imported certificate, using Benstore's own signer.
// BSCerts.dylib compiles its own copy of base-1.46 core/sl_flow.c, sl_sign.c, sl_util.c and sl_zip.c (like BSLC.dylib) and
// supplies the pieces that talk to Apple in the Apple ID flow:
//   sl_dev_profile      -> the imported .mobileprovision instead of downloadTeamProvisioningProfile
//   sl_profile_decode   -> the profile's plist, with a wildcard App ID filled in for the app being signed
//   sl_profile_expiry   -> the profile's ExpirationDate
// sl_device_install (the actual install) is provided by the caller: BSCerts.m forwards it to Benstore's own.
#ifndef BSCERT_SIGN_H
#define BSCERT_SIGN_H
#include "sl.h"

typedef struct {
  const sl_identity *id;               // certificate + private key from the .p12
  const uint8_t *profile; size_t profile_len;
  const char *team_id, *team_name;
} bscert_signer;

// Same contract as sl_flow_install_cached (cache_dir keeps the unpacked app; dev NULL = sign + pack only, leaving
// cache_dir/install.ipa). forced_bid NULL = "<original>.<TEAMID>" like the Apple ID flow; for explicit (non-wildcard)
// profiles pass the profile's bundle ID.
int bscert_install_cached(const bscert_signer *s, sl_device *dev, const char *src, const char *cache_dir, const char *forced_bid,
                          sl_progress_fn prog, void *ctx, char *out_bid, size_t obn, char *out_name, size_t onn,
                          char *out_ver, size_t ovn, int64_t *expiry);
// 2.32: next signs put this folder in the app as BSMigrate/ (NULL = none). Any BSMigrate/ already in the app is removed.
void bscert_set_migrate_dir(const char *dir);
#endif
