#!/bin/sh
# BSCerts.dylib (and the tests) compile their own copy of base-1.46's sl_flow.c and sl_sign.c. Two one-line hooks:
#  - sl_flow.c: sl_sign_opts.strip_extensions = bscert_strip_extensions() (0 for certificate installs: keep app extensions)
#  - sl_sign.c: walk() signs each nested bundle with bscert_nested_ents(dir) (app extensions get their own entitlements)
# Usage: sh tools/patch_core.sh /path/to/base-1.46 OUTDIR   -> OUTDIR/sl_flow.c, OUTDIR/sl_sign.c
set -e
SL=${1:?base-1.46}; O=${2:?out dir}; mkdir -p "$O"
{ echo 'int bscert_strip_extensions(void);'; echo "#line 1 \"$SL/core/sl_flow.c\""
  sed 's/sl_sign_opts o = {id, prof\.p, prof\.n, bid, NULL, 1, reuse};/sl_sign_opts o = {id, prof.p, prof.n, bid, NULL, bscert_strip_extensions(), reuse};/' "$SL/core/sl_flow.c"; } > "$O/sl_flow.c"
sed -e 's/^static int sign_bundle(const char \*dir, const char \*ident_override, plist_t ents, int is_main, ctx_t \*c, uint8_t cdhash\[20\]);$/plist_t bscert_nested_ents(const char *dir);\n&/' \
    -e 's/if (!reused \&\& (rc = sign_bundle(full, NULL, NULL, 0, c, ch))) break;/if (!reused \&\& (rc = sign_bundle(full, NULL, bscert_nested_ents(full), 0, c, ch))) break;/' "$SL/core/sl_sign.c" > "$O/sl_sign.c"
[ "$(grep -c 'bscert_strip_extensions(), reuse}' "$O/sl_flow.c")" = 1 ] || { echo "patch_core: sl_flow.c hook didn't apply" >&2; exit 1; }
[ "$(grep -c 'bscert_nested_ents' "$O/sl_sign.c")" = 2 ] || { echo "patch_core: sl_sign.c hook didn't apply" >&2; exit 1; }
