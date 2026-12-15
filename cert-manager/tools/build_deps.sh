#!/bin/sh
# Builds the static deps the cert manager links (mbedtls, libplist, miniz from base-1.46/third_party) for the Linux tests
# and, when SDK is set, for iOS (libplist with Benstore's renamed symbols, like base-1.46/build/plist_renamed.sh).
# Usage: SL=/path/to/base-1.46 OUT=/some/dir [SDK=/path/to/iPhoneOS16.5.sdk] sh tools/build_deps.sh
set -e
: "${SL:?set SL to the base-1.46 source}" "${OUT:?set OUT}"
TP=$SL/third_party
build() {   # $1 = name, $2 = compiler, $3 = extra libplist flags
  O=$OUT/$1; mkdir -p $O/obj; rm -f $O/obj/*.o; F="-O2 -fPIC -w"
  : > $O/jobs
  for f in $TP/mbedtls/library/*.c; do echo "$2 $F -I$TP/mbedtls/include -c $f -o $O/obj/mb_$(basename $f .c).o" >> $O/jobs; done
  for f in common base64 bplist bytearray hashtable jplist jsmn oplist plist ptrarray time64 xplist out-default out-limd out-plutil; do
    echo "$2 $F $3 -DHAVE_STRNDUP -DHAVE_STPCPY -DHAVE_GMTIME_R -DHAVE_TIMEGM -DHAVE_LOCALTIME_R -include $TP/libplist/pkgver.h -I$TP/libplist/include -I$TP/libplist/src -I$TP/libplist/libcnary/include -c $TP/libplist/src/$f.c -o $O/obj/pl_$f.o" >> $O/jobs; done
  for f in node node_list; do echo "$2 $F -I$TP/libplist/libcnary/include -c $TP/libplist/libcnary/$f.c -o $O/obj/cn_$f.o" >> $O/jobs; done
  for f in miniz miniz_tdef miniz_tinfl miniz_zip; do echo "$2 $F -I$TP/miniz -c $TP/miniz/$f.c -o $O/obj/mz_$f.o" >> $O/jobs; done
  xargs -P 8 -I{} sh -c '{}' < $O/jobs
  rm -f $O/libdeps.a; llvm-ar rcs $O/libdeps.a $O/obj/*.o
  echo "$1: $O/libdeps.a ($(ls $O/obj | wc -l) objects)"
}
build linux "clang" ""
if [ -n "$SDK" ]; then build ios "clang -target arm64-apple-ios14.0 -isysroot $SDK" "-include $SL/build/plist_rename.h"; fi
