// Snowstore cert manager: .p12 / .mobileprovision / .zip reading. See bscert_core.h.
#include "bscert_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <time.h>
#include <sys/stat.h>
#include <mbedtls/asn1.h>
#include <mbedtls/oid.h>
#include <mbedtls/pkcs12.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/md.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include "miniz.h"

#define OID_PKCS "\x2A\x86\x48\x86\xF7\x0D\x01"
#define OID_DATA OID_PKCS "\x07\x01"
#define OID_ENCDATA OID_PKCS "\x07\x06"
#define OID_KEYBAG OID_PKCS "\x0C\x0A\x01\x01"
#define OID_SHROUDED OID_PKCS "\x0C\x0A\x01\x02"
#define OID_CERTBAG OID_PKCS "\x0C\x0A\x01\x03"
#define OID_X509 OID_PKCS "\x09\x16\x01"
#define OID_PBES2 OID_PKCS "\x05\x0D"
#define OIDEQ(buf, lit) ((buf)->len == sizeof(lit) - 1 && !memcmp((buf)->p, lit, sizeof(lit) - 1))
#define SEQ (MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE)
#define CTX0 (MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 0)

static void seterr(char *err, size_t n, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
#include <stdarg.h>
static void seterr(char *err, size_t n, const char *fmt, ...) {
  if (!err || !n) return; va_list ap; va_start(ap, fmt); vsnprintf(err, n, fmt, ap); va_end(ap);
}

static int rng(void *ctx, unsigned char *out, size_t n) {
  static mbedtls_ctr_drbg_context drbg; static mbedtls_entropy_context ent; static int ready;
  (void)ctx;
  if (!ready) {
    mbedtls_entropy_init(&ent); mbedtls_ctr_drbg_init(&drbg);
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const unsigned char *)"bscert", 6)) return -1;
    ready = 1;
  }
  return mbedtls_ctr_drbg_random(&drbg, out, n);
}

// ---------------- certificate ----------------
static void name_get(const mbedtls_x509_name *n, const char *oid, size_t ol, char *out, size_t on) {
  for (; n; n = n->next)
    if (n->oid.len == ol && !memcmp(n->oid.p, oid, ol)) {
      size_t l = n->val.len < on - 1 ? n->val.len : on - 1; memcpy(out, n->val.p, l); out[l] = 0; return;
    }
}
static int64_t x509_time(const mbedtls_x509_time *t) {
  struct tm tm = {0}; tm.tm_year = t->year - 1900; tm.tm_mon = t->mon - 1; tm.tm_mday = t->day;
  tm.tm_hour = t->hour; tm.tm_min = t->min; tm.tm_sec = t->sec; return (int64_t)timegm(&tm);
}
static void info_from(const mbedtls_x509_crt *c, bscert_info *o) {
  memset(o, 0, sizeof *o);
  name_get(&c->subject, "\x55\x04\x03", 3, o->cn, sizeof o->cn);
  name_get(&c->subject, "\x55\x04\x0B", 3, o->ou, sizeof o->ou);
  name_get(&c->subject, "\x55\x04\x0A", 3, o->org, sizeof o->org);
  size_t k = 0;
  for (size_t i = 0; i < c->serial.len && k + 3 < sizeof o->serial; i++) k += snprintf(o->serial + k, sizeof o->serial - k, "%02X", c->serial.p[i]);
  o->not_before = x509_time(&c->valid_from); o->not_after = x509_time(&c->valid_to);
}
int bscert_cert_info(const uint8_t *der, size_t n, bscert_info *out) {
  mbedtls_x509_crt c; mbedtls_x509_crt_init(&c);
  int r = mbedtls_x509_crt_parse_der(&c, der, n);
  if (!r) info_from(&c, out);
  mbedtls_x509_crt_free(&c); return r ? -1 : 0;
}

// ---------------- PKCS#12 ----------------
typedef struct { const uint8_t *p; size_t n; } span;
typedef struct { span auth; int has_mac; mbedtls_md_type_t md; span mac, salt; int iter; } pfx_t;
typedef struct {
  const char *pw; mbedtls_pk_context key; int have_key, bad_pw, skipped_cipher, depth;
  uint8_t *certs[16]; size_t cert_len[16]; int n_certs;
} walk_t;

static int parse_pfx(const uint8_t *d, size_t n, pfx_t *x) {
  unsigned char *p = (unsigned char *)d, *end = p + n, *ci_end; size_t len; int ver;
  memset(x, 0, sizeof *x);
  if (mbedtls_asn1_get_tag(&p, end, &len, SEQ)) return -1;
  end = p + len;
  if (mbedtls_asn1_get_int(&p, end, &ver) || ver != 3) return -1;
  if (mbedtls_asn1_get_tag(&p, end, &len, SEQ)) return -1;
  ci_end = p + len;
  mbedtls_asn1_buf oid; if (mbedtls_asn1_get_tag(&p, ci_end, &oid.len, MBEDTLS_ASN1_OID)) return -1;
  oid.p = p; p += oid.len;
  if (!OIDEQ(&oid, OID_DATA)) return -1;   // password-integrity mode only (public-key integrity is never used for these)
  if (mbedtls_asn1_get_tag(&p, ci_end, &len, CTX0)) return -1;
  if (mbedtls_asn1_get_tag(&p, ci_end, &len, MBEDTLS_ASN1_OCTET_STRING)) return -2;   // BER constructed octets: unsupported
  x->auth.p = p; x->auth.n = len; p = ci_end;
  if (p < end) {   // MacData
    unsigned char *md_end;
    if (mbedtls_asn1_get_tag(&p, end, &len, SEQ)) return 0;
    md_end = p + len;
    if (mbedtls_asn1_get_tag(&p, md_end, &len, SEQ)) return 0;
    mbedtls_asn1_buf alg, params;
    if (mbedtls_asn1_get_alg(&p, md_end, &alg, &params) || mbedtls_oid_get_md_alg(&alg, &x->md)) return 0;
    if (mbedtls_asn1_get_tag(&p, md_end, &len, MBEDTLS_ASN1_OCTET_STRING)) return 0;
    x->mac.p = p; x->mac.n = len; p += len;
    if (mbedtls_asn1_get_tag(&p, md_end, &len, MBEDTLS_ASN1_OCTET_STRING)) return 0;
    x->salt.p = p; x->salt.n = len; p += len;
    x->iter = 1; if (p < md_end) mbedtls_asn1_get_int(&p, md_end, &x->iter);
    x->has_mac = 1;
  }
  return 0;
}

// password -> BMPString (UTF-16BE) with the two-byte terminator PKCS#12 wants
static uint8_t *bmp(const char *pw, size_t *outn) {
  size_t l = strlen(pw); uint8_t *o = calloc(l * 2 + 2, 1); size_t k = 0;
  const unsigned char *s = (const unsigned char *)pw;
  while (*s) {
    uint32_t c = *s++;
    if (c >= 0xC0 && (*s & 0xC0) == 0x80) {
      if (c < 0xE0) { c = ((c & 0x1F) << 6) | (*s++ & 0x3F); }
      else if (c < 0xF0 && (s[1] & 0xC0) == 0x80) { c = ((c & 0x0F) << 12) | ((s[0] & 0x3F) << 6) | (s[1] & 0x3F); s += 2; }
    }
    if (c > 0xFFFF) c = '?';
    o[k++] = (uint8_t)(c >> 8); o[k++] = (uint8_t)c;
  }
  k += 2; *outn = k; return o;
}
static int mac_check(const pfx_t *x, const char *pw) {
  const mbedtls_md_info_t *mi = mbedtls_md_info_from_type(x->md); if (!mi) return -1;
  size_t kl = mbedtls_md_get_size(mi), bl; uint8_t key[64], out[64]; uint8_t *b = bmp(pw, &bl); int ok = 0;
  for (int pass = 0; pass < 2 && !ok; pass++) {
    size_t use = pass ? 0 : bl;                     // some tools MAC an empty password as zero bytes
    if (pass && *pw) break;
    if (mbedtls_pkcs12_derivation(key, kl, use ? b : NULL, use, x->salt.p, x->salt.n, x->md, MBEDTLS_PKCS12_DERIVE_MAC_KEY, x->iter)) continue;
    if (mbedtls_md_hmac(mi, key, kl, x->auth.p, x->auth.n, out)) continue;
    ok = x->mac.n == kl && !memcmp(out, x->mac.p, kl);
  }
  free(b); return ok;
}

static void walk_safe(walk_t *w, const uint8_t *d, size_t n);
static void add_cert(walk_t *w, const uint8_t *p, size_t n) {
  if (w->n_certs >= 16) return;
  w->certs[w->n_certs] = malloc(n); memcpy(w->certs[w->n_certs], p, n); w->cert_len[w->n_certs++] = n;
}
static void take_key(walk_t *w, const uint8_t *p, size_t n, int encrypted) {
  if (w->have_key) return;
  int r = mbedtls_pk_parse_key(&w->key, p, n, encrypted ? (const unsigned char *)w->pw : NULL, encrypted ? strlen(w->pw) : 0, rng, NULL);
  if (!r) w->have_key = 1;
  else { if (r == MBEDTLS_ERR_PK_PASSWORD_MISMATCH || r == MBEDTLS_ERR_PK_PASSWORD_REQUIRED) w->bad_pw = 1;
         mbedtls_pk_free(&w->key); mbedtls_pk_init(&w->key); }
}
static void walk_bag(walk_t *w, unsigned char *p, const unsigned char *end) {
  size_t len; mbedtls_asn1_buf oid;
  if (mbedtls_asn1_get_tag(&p, end, &oid.len, MBEDTLS_ASN1_OID)) return;
  oid.p = p; p += oid.len;
  if (mbedtls_asn1_get_tag(&p, end, &len, CTX0)) return;
  unsigned char *v = p, *vend = p + len;
  if (OIDEQ(&oid, OID_SHROUDED) || OIDEQ(&oid, OID_KEYBAG)) {
    unsigned char *q = v; size_t l2; if (mbedtls_asn1_get_tag(&q, vend, &l2, SEQ)) return;
    take_key(w, v, (size_t)(q + l2 - v), OIDEQ(&oid, OID_SHROUDED));
  } else if (OIDEQ(&oid, OID_CERTBAG)) {
    mbedtls_asn1_buf cid;
    if (mbedtls_asn1_get_tag(&v, vend, &len, SEQ)) return;
    if (mbedtls_asn1_get_tag(&v, vend, &cid.len, MBEDTLS_ASN1_OID)) return;
    cid.p = v; v += cid.len;
    if (!OIDEQ(&cid, OID_X509)) return;
    if (mbedtls_asn1_get_tag(&v, vend, &len, CTX0)) return;
    if (mbedtls_asn1_get_tag(&v, vend, &len, MBEDTLS_ASN1_OCTET_STRING)) return;
    add_cert(w, v, len);
  }
}
static void walk_safe(walk_t *w, const uint8_t *d, size_t n) {   // SafeContents ::= SEQUENCE OF SafeBag
  unsigned char *p = (unsigned char *)d, *end = p + n; size_t len;
  if (mbedtls_asn1_get_tag(&p, end, &len, SEQ)) return;
  end = p + len;
  while (p < end) {
    if (mbedtls_asn1_get_tag(&p, end, &len, SEQ)) return;
    walk_bag(w, p, p + len); p += len;
  }
}
static void walk_encrypted(walk_t *w, unsigned char *p, const unsigned char *end) {   // EncryptedData
  size_t len; int ver; mbedtls_asn1_buf ctype, alg, params;
  if (mbedtls_asn1_get_tag(&p, end, &len, SEQ)) return;
  end = p + len;
  if (mbedtls_asn1_get_int(&p, end, &ver)) return;
  if (mbedtls_asn1_get_tag(&p, end, &len, SEQ)) return;
  end = p + len;
  if (mbedtls_asn1_get_tag(&p, end, &ctype.len, MBEDTLS_ASN1_OID)) return;
  p += ctype.len;
  if (mbedtls_asn1_get_alg(&p, end, &alg, &params)) return;
  if (p >= end || *p != (MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0)) { w->skipped_cipher = 1; return; }   // [0] IMPLICIT OCTET STRING
  p++; if (mbedtls_asn1_get_len(&p, end, &len)) return;
  uint8_t *out = malloc(len + 32); size_t olen = 0; int r;
  if (OIDEQ(&alg, OID_PBES2))
    r = mbedtls_pkcs5_pbes2_ext(&params, MBEDTLS_PKCS5_DECRYPT, (const unsigned char *)w->pw, strlen(w->pw), p, len, out, len + 32, &olen);
  else {
    mbedtls_md_type_t md; mbedtls_cipher_type_t ct;
    if (mbedtls_oid_get_pkcs12_pbe_alg(&alg, &md, &ct)) { w->skipped_cipher = 1; free(out); return; }   // e.g. RC2-40 (old exports)
    r = mbedtls_pkcs12_pbe_ext(&params, MBEDTLS_PKCS12_PBE_DECRYPT, ct, md, (const unsigned char *)w->pw, strlen(w->pw), p, len, out, len + 32, &olen);
  }
  if (!r) walk_safe(w, out, olen);
  else if (r == MBEDTLS_ERR_PKCS12_PASSWORD_MISMATCH || r == MBEDTLS_ERR_PKCS5_PASSWORD_MISMATCH) w->bad_pw = 1;
  else w->skipped_cipher = 1;
  free(out);
}
static void walk_auth(walk_t *w, span auth) {   // AuthenticatedSafe ::= SEQUENCE OF ContentInfo
  unsigned char *p = (unsigned char *)auth.p, *end = p + auth.n; size_t len;
  if (mbedtls_asn1_get_tag(&p, end, &len, SEQ)) return;
  end = p + len;
  while (p < end) {
    unsigned char *ci; mbedtls_asn1_buf oid;
    if (mbedtls_asn1_get_tag(&p, end, &len, SEQ)) return;
    ci = p + len;
    if (mbedtls_asn1_get_tag(&p, ci, &oid.len, MBEDTLS_ASN1_OID)) return;
    oid.p = p; p += oid.len;
    if (!mbedtls_asn1_get_tag(&p, ci, &len, CTX0)) {
      if (OIDEQ(&oid, OID_DATA)) { if (!mbedtls_asn1_get_tag(&p, ci, &len, MBEDTLS_ASN1_OCTET_STRING)) walk_safe(w, p, len); }
      else if (OIDEQ(&oid, OID_ENCDATA)) walk_encrypted(w, p, p + len);
    }
    p = ci;
  }
}

int bscert_p12_password_ok(const uint8_t *d, size_t n, const char *pw) {
  pfx_t x; if (parse_pfx(d, n, &x) || !x.has_mac) return -1;
  return mac_check(&x, pw ? pw : "");
}

int bscert_p12_open(const uint8_t *d, size_t n, const char *pw, const uint8_t *hint, size_t hint_len,
                    bscert_p12 *out, char *err, size_t errn) {
  memset(out, 0, sizeof *out); if (!pw) pw = "";
  pfx_t x; int pr = parse_pfx(d, n, &x);
  if (pr == -2) { seterr(err, errn, "this .p12 uses an old encoding (BER) Snowstore can't read. Re-export it from Keychain Access or with OpenSSL."); return BSCERT_ERR; }
  if (pr) { seterr(err, errn, "this isn't a .p12 certificate file"); return BSCERT_ERR; }
  if (x.has_mac && !mac_check(&x, pw)) { seterr(err, errn, "wrong password for this .p12"); return BSCERT_BAD_PASSWORD; }
  walk_t w; memset(&w, 0, sizeof w); w.pw = pw; mbedtls_pk_init(&w.key);
  walk_auth(&w, x.auth);
  int rc = BSCERT_ERR;
  if (!w.have_key) {
    if (w.bad_pw) { seterr(err, errn, "wrong password for this .p12"); rc = BSCERT_BAD_PASSWORD; }
    else seterr(err, errn, "no private key in this .p12%s", w.skipped_cipher ? " that Snowstore can decrypt (unsupported cipher). Re-export it with a newer tool (OpenSSL 3 / Keychain Access)" : "");
    goto done;
  }
  out->n_certs = w.n_certs;
  for (int pass = 0; pass < 2 && !out->cert_der; pass++) {
    int cnt = pass ? (hint ? 1 : 0) : w.n_certs;
    for (int i = 0; i < cnt && !out->cert_der; i++) {
      const uint8_t *cd = pass ? hint : w.certs[i]; size_t cl = pass ? hint_len : w.cert_len[i];
      mbedtls_x509_crt c; mbedtls_x509_crt_init(&c);
      if (!mbedtls_x509_crt_parse_der(&c, cd, cl) && !mbedtls_pk_check_pair(&c.pk, &w.key, rng, NULL)) {
        out->cert_der = malloc(cl); memcpy(out->cert_der, cd, cl); out->cert_len = cl; info_from(&c, &out->info);
      }
      mbedtls_x509_crt_free(&c);
    }
  }
  if (!out->cert_der) {
    seterr(err, errn, w.n_certs || hint ? "the certificate in this .p12 doesn't match its private key" :
                      w.skipped_cipher ? "couldn't decrypt the certificate in this .p12 (old RC2 cipher)" : "no certificate in this .p12");
    goto done;
  }
  { size_t cap = 16384; unsigned char *pem = calloc(cap, 1);
    if (mbedtls_pk_write_key_pem(&w.key, pem, cap)) { free(pem); seterr(err, errn, "couldn't read the private key"); free(out->cert_der); out->cert_der = NULL; goto done; }
    out->key_pem = (char *)pem; }
  rc = BSCERT_OK;
done:
  for (int i = 0; i < w.n_certs; i++) free(w.certs[i]);
  mbedtls_pk_free(&w.key);
  return rc;
}
void bscert_p12_free(bscert_p12 *p) {
  if (p->key_pem) { memset(p->key_pem, 0, strlen(p->key_pem)); free(p->key_pem); }
  free(p->cert_der); memset(p, 0, sizeof *p);
}

// ---------------- provisioning profile ----------------
plist_t bscert_profile_plist(const uint8_t *p, size_t n) {
  const uint8_t *s = NULL, *e = NULL;
  for (size_t i = 0; i + 5 < n; i++) if (!memcmp(p + i, "<?xml", 5)) { s = p + i; break; }
  if (!s) return NULL;
  for (size_t i = s - p; i + 8 <= n; i++) if (!memcmp(p + i, "</plist>", 8)) e = p + i + 8;
  if (!e) return NULL;
  plist_t pl = NULL; plist_from_xml((const char *)s, (uint32_t)(e - s), &pl);
  if (pl && plist_get_node_type(pl) != PLIST_DICT) { plist_free(pl); pl = NULL; }
  return pl;
}
static const char *dstr(plist_t d, const char *k) {
  plist_t v = plist_dict_get_item(d, k); return v && plist_get_node_type(v) == PLIST_STRING ? plist_get_string_ptr(v, NULL) : NULL;
}
static int dbool(plist_t d, const char *k) {
  plist_t v = plist_dict_get_item(d, k); uint8_t b = 0; if (v && plist_get_node_type(v) == PLIST_BOOLEAN) plist_get_bool_val(v, &b); return b;
}
static int64_t ddate(plist_t d, const char *k) {
  plist_t v = plist_dict_get_item(d, k); int64_t t = 0; if (v && plist_get_node_type(v) == PLIST_DATE) plist_get_unix_date_val(v, &t); return t;
}
int bscert_profile_parse(const uint8_t *p, size_t n, bscert_profile *o, char *err, size_t errn) {
  memset(o, 0, sizeof *o);
  plist_t d = bscert_profile_plist(p, n);
  if (!d) { seterr(err, errn, "this isn't a provisioning profile (.mobileprovision)"); return -1; }
  snprintf(o->name, sizeof o->name, "%s", dstr(d, "Name") ?: "");
  snprintf(o->uuid, sizeof o->uuid, "%s", dstr(d, "UUID") ?: "");
  snprintf(o->team_name, sizeof o->team_name, "%s", dstr(d, "TeamName") ?: "");
  snprintf(o->app_id_name, sizeof o->app_id_name, "%s", dstr(d, "AppIDName") ?: "");
  plist_t t = plist_dict_get_item(d, "TeamIdentifier");
  if (t && plist_get_node_type(t) == PLIST_ARRAY && plist_array_get_size(t)) {
    plist_t t0 = plist_array_get_item(t, 0);
    if (plist_get_node_type(t0) == PLIST_STRING) snprintf(o->team, sizeof o->team, "%s", plist_get_string_ptr(t0, NULL));
  }
  o->created = ddate(d, "CreationDate"); o->expires = ddate(d, "ExpirationDate");
  plist_t ents = plist_dict_get_item(d, "Entitlements");
  if (ents && plist_get_node_type(ents) == PLIST_DICT) {
    snprintf(o->app_id, sizeof o->app_id, "%s", dstr(ents, "application-identifier") ?: "");
    o->get_task_allow = dbool(ents, "get-task-allow");
  }
  if (!o->team[0] && o->app_id[0]) { const char *dot = strchr(o->app_id, '.'); if (dot && (size_t)(dot - o->app_id) < sizeof o->team) { memcpy(o->team, o->app_id, dot - o->app_id); o->team[dot - o->app_id] = 0; } }
  size_t al = strlen(o->app_id); o->wildcard = al && o->app_id[al - 1] == '*';
  o->all_devices = dbool(d, "ProvisionsAllDevices");
  plist_t dev = plist_dict_get_item(d, "ProvisionedDevices");
  if (dev && plist_get_node_type(dev) == PLIST_ARRAY) o->n_devices = (int)plist_array_get_size(dev);
  plist_t certs = plist_dict_get_item(d, "DeveloperCertificates");
  if (certs && plist_get_node_type(certs) == PLIST_ARRAY) o->n_certs = (int)plist_array_get_size(certs);
  snprintf(o->kind, sizeof o->kind, "%s", o->all_devices ? "Enterprise" : o->n_devices ? (o->get_task_allow ? "Development" : "Ad Hoc") : "App Store");
  plist_free(d);
  if (!o->team[0] || !o->app_id[0]) { seterr(err, errn, "this provisioning profile has no team or App ID"); return -1; }
  return 0;
}
int bscert_profile_has_cert(const uint8_t *p, size_t n, const uint8_t *der, size_t dl) {
  plist_t d = bscert_profile_plist(p, n); if (!d) return 0;
  plist_t certs = plist_dict_get_item(d, "DeveloperCertificates"); int found = 0;
  for (uint32_t i = 0; certs && plist_get_node_type(certs) == PLIST_ARRAY && i < plist_array_get_size(certs) && !found; i++) {
    plist_t c = plist_array_get_item(certs, i); uint64_t l = 0;
    if (plist_get_node_type(c) != PLIST_DATA) continue;
    const char *v = plist_get_data_ptr(c, &l);
    found = v && l == dl && !memcmp(v, der, dl);
  }
  plist_free(d); return found;
}
int bscert_profile_has_device(const uint8_t *p, size_t n, const char *udid) {
  plist_t d = bscert_profile_plist(p, n); if (!d) return 0;
  int found = dbool(d, "ProvisionsAllDevices");
  plist_t dev = plist_dict_get_item(d, "ProvisionedDevices");
  for (uint32_t i = 0; !found && udid && dev && plist_get_node_type(dev) == PLIST_ARRAY && i < plist_array_get_size(dev); i++) {
    plist_t u = plist_array_get_item(dev, i);
    found = plist_get_node_type(u) == PLIST_STRING && !strcasecmp(plist_get_string_ptr(u, NULL), udid);
  }
  plist_free(d); return found;
}
int bscert_appid_matches(const char *app_id, const char *bid) {
  const char *dot = app_id ? strchr(app_id, '.') : NULL; if (!dot || !bid || !*bid) return 0;
  const char *pat = dot + 1; size_t pl = strlen(pat);
  if (pl && pat[pl - 1] == '*') return !strncmp(bid, pat, pl - 1);
  return !strcmp(bid, pat);
}
void bscert_patch_entitlements(plist_t ents, const char *bid) {
  if (!ents || plist_get_node_type(ents) != PLIST_DICT || !bid) return;
  const char *aid = dstr(ents, "application-identifier"); if (!aid) return;
  size_t al = strlen(aid); const char *dot = strchr(aid, '.');
  if (!al || aid[al - 1] != '*' || !dot) return;   // explicit App ID: nothing to fill in
  char team[64]; size_t tl = (size_t)(dot - aid); if (tl >= sizeof team) return;
  memcpy(team, aid, tl); team[tl] = 0;
  char *pattern = strdup(aid), concrete[700]; snprintf(concrete, sizeof concrete, "%s.%s", team, bid);
  plist_dict_set_item(ents, "application-identifier", plist_new_string(concrete));
  plist_t kg = plist_dict_get_item(ents, "keychain-access-groups");
  for (uint32_t i = 0; kg && plist_get_node_type(kg) == PLIST_ARRAY && i < plist_array_get_size(kg); i++) {
    plist_t g = plist_array_get_item(kg, i);
    if (plist_get_node_type(g) == PLIST_STRING && !strcmp(plist_get_string_ptr(g, NULL), pattern)) plist_set_string_val(g, concrete);
  }
  free(pattern);
}

// ---------------- zip ----------------
static int has_ext(const char *name, const char *ext) {
  size_t n = strlen(name), e = strlen(ext); return n > e && !strcasecmp(name + n - e, ext);
}
int bscert_password_candidates(const char *text, size_t n, char out[][128], int max) {
  int k = 0; size_t i = 0;
  while (i < n && k < max) {
    size_t j = i; while (j < n && text[j] != '\n' && text[j] != '\r') j++;
    char line[512]; size_t l = j - i < sizeof line - 1 ? j - i : sizeof line - 1; memcpy(line, text + i, l); line[l] = 0;
    i = j + 1;
    char *s = line; while (*s && isspace((unsigned char)*s)) s++;
    char *e = s + strlen(s); while (e > s && isspace((unsigned char)e[-1])) *--e = 0;
    if (!*s) continue;
    char *sep = strpbrk(s, ":=");
    char low[512]; size_t q; for (q = 0; s[q] && q < sizeof low - 1; q++) low[q] = (char)tolower((unsigned char)s[q]); low[q] = 0;
    char *cand = NULL;
    if (sep && (strstr(low, "pass") || strstr(low, "pwd"))) { cand = sep + 1; while (*cand && isspace((unsigned char)*cand)) cand++; }
    else if (!sep && !strchr(s, ' ') && strlen(s) <= 64) cand = s;
    if (!cand || !*cand || strlen(cand) >= 128) continue;
    int dup = 0; for (int t = 0; t < k; t++) if (!strcmp(out[t], cand)) dup = 1;
    if (!dup) snprintf(out[k++], 128, "%s", cand);
  }
  return k;
}
int bscert_zip_scan(const char *zip_path, const char *out_dir, bscert_zip *o, char *err, size_t errn) {
  memset(o, 0, sizeof *o);
  mz_zip_archive z; memset(&z, 0, sizeof z);
  if (!mz_zip_reader_init_file(&z, zip_path, 0)) { seterr(err, errn, "couldn't open the zip"); return -1; }
  mkdir(out_dir, 0700);
  int n = (int)mz_zip_reader_get_num_files(&z), rc = 0;
  for (int i = 0; i < n; i++) {
    mz_zip_archive_file_stat st; if (!mz_zip_reader_file_stat(&z, i, &st) || st.m_is_directory) continue;
    const char *name = st.m_filename, *base = strrchr(name, '/'); base = base ? base + 1 : name;
    if (!strncmp(name, "__MACOSX/", 9) || base[0] == '.') continue;
    if (!strncmp(name, "Payload/", 8) && strstr(name, ".app/")) { o->is_app = 1; continue; }
    int is_p12 = has_ext(base, ".p12") || has_ext(base, ".pfx"), is_prof = has_ext(base, ".mobileprovision"), is_txt = has_ext(base, ".txt");
    if (is_p12) o->n_p12++;
    if (is_prof) o->n_profiles++;
    if ((is_p12 && o->n_p12 == 1 && st.m_uncomp_size < (1 << 20)) || (is_prof && o->n_profiles == 1 && st.m_uncomp_size < (4 << 20))) {
      char *dst = is_p12 ? o->p12 : o->profile;
      snprintf(dst, 1024, "%s/%s", out_dir, is_p12 ? "cert.p12" : "profile.mobileprovision");
      if (!mz_zip_reader_extract_to_file(&z, i, dst, 0)) { seterr(err, errn, "couldn't unpack %s from the zip", base); rc = -1; break; }
    } else if (is_txt && st.m_uncomp_size < 8192) {
      size_t len = 0; char *t = mz_zip_reader_extract_to_heap(&z, i, &len, 0);
      if (t) { o->n_passwords += bscert_password_candidates(t, len, o->passwords + o->n_passwords, 8 - o->n_passwords); mz_free(t); }
    }
  }
  mz_zip_reader_end(&z);
  return rc;
}

static int bid_taken(const char *b, const char *const *taken, int nt) { for (int i = 0; i < nt; i++) if (taken[i] && !strcmp(taken[i], b)) return 1; return 0; }
int bscert_pick_bundle_id(const char *app_id, const char *team, const char *obid, const char *const *taken, int ntaken, char *out, size_t n) {
  const char *dot = app_id ? strchr(app_id, '.') : NULL; const char *pat = dot ? dot + 1 : (app_id ? app_id : "");
  size_t pl = strlen(pat); if (!obid || !*obid || !out || n < 2) return -1;
  // Explicit (single) App ID, e.g. FlareStore's random "TEAM.net.elephant5983.ursama-jor4178": the profile's entitlements are
  // signed in as they are, and the app keeps its own bundle ID (what ESign/Feather/zsign do), so it's named like a "*" profile.
  char prefix[300]; if (pl && pat[pl - 1] == '*') snprintf(prefix, sizeof prefix, "%.*s", (int)(pl - 1), pat); else prefix[0] = 0;
  const char *t = team ? team : ""; size_t tl = strlen(t), ol = strlen(obid);
  char base[600]; int team_suffix = 0;
  if (!prefix[0]) {
    if (!tl || (ol > tl && !strcmp(obid + ol - tl, t))) snprintf(base, sizeof base, "%s", obid);
    else { snprintf(base, sizeof base, "%s.%s", obid, t); team_suffix = 1; }
  } else if (!strncmp(obid, prefix, strlen(prefix))) snprintf(base, sizeof base, "%s", obid);
  else snprintf(base, sizeof base, "%s%s", prefix, obid);
  if (!bid_taken(base, taken, ntaken)) { snprintf(out, n, "%s", base); return 0; }
  for (int k = 2; k < 100; k++) {
    char cand[700];
    if (team_suffix) snprintf(cand, sizeof cand, "%.*s.copy%d.%s", (int)(strlen(base) - tl - 1), base, k, t);
    else snprintf(cand, sizeof cand, "%s.copy%d", base, k);
    if (!bid_taken(cand, taken, ntaken)) { snprintf(out, n, "%s", cand); return 0; }
  }
  return -1;
}

static int starts(const uint8_t *h, size_t n, const char *m, size_t ml) { return n >= ml && !memcmp(h, m, ml); }
int bscert_sniff_ipa(const uint8_t *head, size_t hn, const uint8_t *tail, size_t tn, long long size, char *why, size_t wn) {
  double mb = size / 1e6;
  if (size <= 0 || !hn) { snprintf(why, wn, "the file is empty (0 bytes). The download didn't finish or the link is broken"); return 1; }
  int eocd = 0; for (size_t i = tn >= 22 ? tn - 22 + 1 : 0; i-- > 0;) if (tail[i] == 'P' && tail[i + 1] == 'K' && tail[i + 2] == 5 && tail[i + 3] == 6) { eocd = 1; break; }
  if (eocd) return 0;   // a zip miniz can find its directory in (a stub in front is fine too)
  if (starts(head, hn, "PK\x03\x04", 4)) { snprintf(why, wn, "the file is cut off: it starts like an IPA but its end is missing (only %.1f MB arrived). Download it again", mb); return 1; }
  size_t s = 0; while (s < hn && (head[s] == ' ' || head[s] == '\n' || head[s] == '\r' || head[s] == '\t' || head[s] == 0xEF || head[s] == 0xBB || head[s] == 0xBF)) s++;
  const uint8_t *t = head + s; size_t tl = hn - s;
  if (tl >= 5 && (!strncasecmp((const char *)t, "<!doc", 5) || !strncasecmp((const char *)t, "<html", 5) || !strncasecmp((const char *)t, "<head", 5)))
    { snprintf(why, wn, "it's a web page (HTML), not an app. The link opens a page instead of the .ipa file itself (%.1f KB)", size / 1e3); return 1; }
  if (starts(t, tl, "version https://git-lfs", 23)) { snprintf(why, wn, "it's a Git LFS pointer (a small text stand-in), not the app. Use the repo's release download or the LFS media link"); return 1; }
  if (tl && (t[0] == '{' || t[0] == '[')) {
    char ex[121]; size_t k = 0; for (size_t i = 0; i < tl && k < 120; i++) ex[k++] = (t[i] >= 32 && t[i] < 127) ? (char)t[i] : ' '; ex[k] = 0;
    snprintf(why, wn, "the server sent a JSON message instead of the app: %s", ex); return 1; }
  if (starts(head, hn, "!<arch>\ndebian", 14) || starts(head, hn, "!<arch>", 7))
    { snprintf(why, wn, "it's a .deb jailbreak tweak package, not an app. Snowstore installs .ipa apps: get the .ipa build (one with the tweak already inside)"); return 1; }
  if (hn >= 4 && ((head[0] == 0xCF && head[1] == 0xFA && head[2] == 0xED && head[3] == 0xFE) || (head[0] == 0xCA && head[1] == 0xFE && head[2] == 0xBA && head[3] == 0xBE)))
    { snprintf(why, wn, "it's a bare program or tweak library (Mach-O), not an app. Tweak .dylib files go in the Modded tab, apps need to be an .ipa"); return 1; }
  if (starts(head, hn, "\x1f\x8b", 2)) { snprintf(why, wn, "it's a .tar.gz/.gz archive, not an IPA. Unpack it and install the .ipa inside"); return 1; }
  if (starts(head, hn, "7z\xBC\xAF\x27\x1C", 6)) { snprintf(why, wn, "it's a 7-Zip archive, not an IPA. Unpack it and install the .ipa inside"); return 1; }
  if (starts(head, hn, "Rar!", 4)) { snprintf(why, wn, "it's a RAR archive, not an IPA. Unpack it and install the .ipa inside"); return 1; }
  if (starts(head, hn, "xar!", 4)) { snprintf(why, wn, "it's a Mac installer package (.pkg/xar), not an iPhone app"); return 1; }
  if (starts(head, hn, "bplist", 6) || starts(t, tl, "<?xml", 5)) { snprintf(why, wn, "it's a plist/XML file, not an app"); return 1; }
  snprintf(why, wn, "it isn't an IPA (zip): it starts with bytes %02X %02X %02X %02X (%.1f MB)", head[0], hn > 1 ? head[1] : 0, hn > 2 ? head[2] : 0, hn > 3 ? head[3] : 0, mb);
  return 1;
}

// ---------------- app extensions (2.30) ----------------
static uint32_t rd32(const uint8_t *p, int be) {
  return be ? ((uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]) : (p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24);
}
static plist_t slice_ents(const uint8_t *b, size_t n) {
  if (n < 32) return NULL;
  uint32_t magic = rd32(b, 0); if (magic != 0xfeedfacf && magic != 0xfeedface) return NULL;
  size_t p = magic == 0xfeedfacf ? 32 : 28; uint32_t ncmds = rd32(b + 16, 0);
  for (uint32_t i = 0; i < ncmds && p + 8 <= n; i++) {
    uint32_t cmd = rd32(b + p, 0), sz = rd32(b + p + 4, 0); if (sz < 8) break;
    if (cmd == 0x1d && p + 16 <= n) {   // LC_CODE_SIGNATURE -> SuperBlob -> entitlements blob (0xfade7171)
      uint32_t off = rd32(b + p + 8, 0), len = rd32(b + p + 12, 0);
      if ((size_t)off + len > n || len < 12) return NULL;
      const uint8_t *sb = b + off; if (rd32(sb, 1) != 0xfade0cc0) return NULL;
      uint32_t cnt = rd32(sb + 8, 1);
      for (uint32_t j = 0; j < cnt && 12 + 8 * (size_t)j + 8 <= len; j++) {
        uint32_t o = rd32(sb + 12 + 8 * j + 4, 1); if ((size_t)o + 8 > len) continue;
        if (rd32(sb + o, 1) == 0xfade7171) {
          uint32_t l = rd32(sb + o + 4, 1); if (l < 8 || (size_t)o + l > len) return NULL;
          plist_t pl = NULL; plist_from_memory((const char *)sb + o + 8, l - 8, &pl, NULL);
          if (pl && plist_get_node_type(pl) != PLIST_DICT) { plist_free(pl); pl = NULL; }
          return pl;
        }
      }
      return NULL;
    }
    p += sz;
  }
  return NULL;
}
plist_t bscert_macho_entitlements(const uint8_t *b, size_t n) {
  if (n >= 8 && rd32(b, 1) == 0xcafebabe) {
    uint32_t nf = rd32(b + 4, 1);
    for (uint32_t i = 0; i < nf && 8 + 20 * (size_t)i + 20 <= n; i++) {
      uint32_t off = rd32(b + 8 + 20 * i + 8, 1), sz = rd32(b + 8 + 20 * i + 12, 1);
      if ((size_t)off + sz > n) continue;
      plist_t e = slice_ents(b + off, sz); if (e) return e;
    }
    return NULL;
  }
  return slice_ents(b, n);
}
static int pat_ok(const char *pat, const char *v) {
  if (!pat || !v) return 0;
  size_t pl = strlen(pat);
  return !strcmp(pat, v) || !strcmp(pat, "*") || (pl && pat[pl - 1] == '*' && !strncmp(pat, v, pl - 1));
}
static int any_ok(plist_t arr, const char *v) {
  for (uint32_t i = 0; i < plist_array_get_size(arr); i++) {
    plist_t it = plist_array_get_item(arr, i);
    if (plist_get_node_type(it) == PLIST_STRING && pat_ok(plist_get_string_ptr(it, NULL), v)) return 1;
  }
  return 0;
}
static void addnote(char *note, size_t nn, const char *k) {
  if (!note || !nn) return; size_t l = strlen(note);
  snprintf(note + l, nn - l, "%s%s", l ? ", " : "", k);
}
plist_t bscert_appex_entitlements(plist_t requested, plist_t profile_ents, const char *bid, char *dropped, size_t dn) {
  if (dropped && dn) dropped[0] = 0;
  if (!profile_ents || plist_get_node_type(profile_ents) != PLIST_DICT) return NULL;
  plist_t base = plist_copy(profile_ents); bscert_patch_entitlements(base, bid);
  if (!requested || plist_get_node_type(requested) != PLIST_DICT) return base;   // nothing to go by: like the main app
  plist_t out = plist_new_dict();
  const char *always[] = {"application-identifier", "com.apple.developer.team-identifier", "get-task-allow", NULL};
  for (int i = 0; always[i]; i++) { plist_t v = plist_dict_get_item(base, always[i]); if (v) plist_dict_set_item(out, always[i], plist_copy(v)); }
  plist_dict_iter it = NULL; plist_dict_new_iter(requested, &it);
  for (;;) {
    char *k = NULL; plist_t rv = NULL; plist_dict_next_item(requested, it, &k, &rv); if (!k) break;
    int skip = 0; for (int i = 0; always[i]; i++) if (!strcmp(k, always[i])) skip = 1;
    plist_t pv = skip ? NULL : plist_dict_get_item(base, k);
    if (skip) { free(k); continue; }
    if (!pv) { addnote(dropped, dn, k); free(k); continue; }   // the profile doesn't grant it
    plist_type pt = plist_get_node_type(pv), rt = plist_get_node_type(rv);
    if (!strcmp(k, "keychain-access-groups")) plist_dict_set_item(out, k, plist_copy(pv));   // the original team's groups can't be signed
    else if (pt == PLIST_ARRAY && rt == PLIST_ARRAY) {   // e.g. networkextension: only the values the binary asks for
      plist_t a = plist_new_array();
      for (uint32_t i = 0; i < plist_array_get_size(rv); i++) {
        plist_t x = plist_array_get_item(rv, i);
        if (plist_get_node_type(x) == PLIST_STRING && any_ok(pv, plist_get_string_ptr(x, NULL))) plist_array_append_item(a, plist_copy(x));
        else if (plist_get_node_type(x) == PLIST_STRING) { char t[600]; snprintf(t, sizeof t, "%s=%s", k, plist_get_string_ptr(x, NULL)); addnote(dropped, dn, t); }
      }
      if (plist_array_get_size(a)) plist_dict_set_item(out, k, a); else plist_free(a);
    } else if (pt == PLIST_ARRAY && rt == PLIST_STRING) {
      if (any_ok(pv, plist_get_string_ptr(rv, NULL))) plist_dict_set_item(out, k, plist_copy(rv)); else addnote(dropped, dn, k);
    } else if (pt == PLIST_STRING && rt == PLIST_STRING) {
      plist_dict_set_item(out, k, plist_copy(pat_ok(plist_get_string_ptr(pv, NULL), plist_get_string_ptr(rv, NULL)) ? rv : pv));
    } else if (pt == PLIST_STRING && rt == PLIST_ARRAY) {   // profile "*" vs. a list
      const char *ps = plist_get_string_ptr(pv, NULL); plist_t a = plist_new_array();
      for (uint32_t i = 0; i < plist_array_get_size(rv); i++) { plist_t x = plist_array_get_item(rv, i);
        if (plist_get_node_type(x) == PLIST_STRING && pat_ok(ps, plist_get_string_ptr(x, NULL))) plist_array_append_item(a, plist_copy(x)); }
      if (plist_array_get_size(a)) plist_dict_set_item(out, k, a); else { plist_free(a); addnote(dropped, dn, k); }
    } else plist_dict_set_item(out, k, plist_copy(pv));   // bools and anything else: what the profile says
    free(k);
  }
  free(it); plist_free(base);
  return out;
}
void bscert_nested_bundle_id(const char *old_main, const char *new_main, const char *cur, char *out, size_t n) {
  size_t nl = new_main ? strlen(new_main) : 0, ol = old_main ? strlen(old_main) : 0;
  if (!cur || !*cur) { snprintf(out, n, "%s", new_main ? new_main : ""); return; }
  if (nl && !strncmp(cur, new_main, nl) && cur[nl] == '.') { snprintf(out, n, "%s", cur); return; }   // already renamed
  if (ol && !strncmp(cur, old_main, ol) && cur[ol] == '.') { snprintf(out, n, "%s%s", new_main, cur + ol); return; }
  const char *last = strrchr(cur, '.'); snprintf(out, n, "%s.%s", new_main, last ? last + 1 : cur);
}

// ---------- 2.32: moving Snowstore's data into a certificate-signed copy ----------
#include <dirent.h>
#include <unistd.h>
#include <errno.h>
static int mkdirs_(const char *p) {
  char t[4096]; snprintf(t, sizeof t, "%s", p);
  for (char *s = t + 1; *s; s++) if (*s == '/') { *s = 0; mkdir(t, 0755); *s = '/'; }
  return mkdir(t, 0755) && errno != EEXIST ? -1 : 0;
}
static int zip_walk(mz_zip_archive *z, const char *root, const char *rel, int mode, int depth, long long *bytes) {
  char dp[4096]; snprintf(dp, sizeof dp, "%s%s%s", root, *rel ? "/" : "", rel);
  DIR *d = opendir(dp); if (!d) return 0;
  struct dirent *e; int rc = 0;
  while (!rc && (e = readdir(d))) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    char r2[4096], full[4200]; snprintf(r2, sizeof r2, "%s%s%s", rel, *rel ? "/" : "", e->d_name); snprintf(full, sizeof full, "%s/%s", root, r2);
    struct stat st; if (lstat(full, &st)) continue;
    int in_apps = !strncmp(r2, "Apps/", 5) && !strchr(r2 + 5, '/');   // directly under Apps/
    if (S_ISDIR(st.st_mode)) {
      if (in_apps && mode == 0) continue;            // app caches go in the second zip
      rc = zip_walk(z, root, r2, mode, depth + 1, bytes);
    } else if (S_ISREG(st.st_mode)) {
      int is_cache = !strncmp(r2, "Apps/", 5) && strchr(r2 + 5, '/');
      if (is_cache != (mode == 1)) continue;
      if (!mz_zip_writer_add_file(z, r2, full, NULL, 0, MZ_NO_COMPRESSION)) rc = -1;
      else if (bytes) *bytes += st.st_size;
    }
  }
  closedir(d); return rc;
}
int bscert_zip_tree(const char *root, const char *out, int mode, long long *bytes) {
  if (bytes) *bytes = 0;
  mz_zip_archive z; memset(&z, 0, sizeof z); unlink(out);
  if (!mz_zip_writer_init_file(&z, out, 0)) return -1;
  int rc = zip_walk(&z, root, "", mode, 0, bytes);
  if (!mz_zip_writer_finalize_archive(&z)) rc = -1;
  mz_zip_writer_end(&z);
  return rc;
}
int bscert_unzip_tree(const char *zip, const char *dest) {
  mz_zip_archive z; memset(&z, 0, sizeof z);
  if (!mz_zip_reader_init_file(&z, zip, 0)) return -1;
  int rc = 0; mkdirs_(dest);
  for (mz_uint i = 0; i < mz_zip_reader_get_num_files(&z) && !rc; i++) {
    char name[2048]; mz_zip_reader_get_filename(&z, i, name, sizeof name);
    if (!name[0] || name[0] == '/' || strstr(name, "..")) continue;   // stay inside dest
    char p[4096]; snprintf(p, sizeof p, "%s/%s", dest, name);
    if (mz_zip_reader_is_file_a_directory(&z, i)) { mkdirs_(p); continue; }
    char *sl = strrchr(p, '/'); if (sl) { *sl = 0; mkdirs_(p); *sl = '/'; }
    char tmp[4200]; snprintf(tmp, sizeof tmp, "%s.bsmig", p);
    if (!mz_zip_reader_extract_to_file(&z, i, tmp, 0) || rename(tmp, p)) { unlink(tmp); rc = -1; }
  }
  mz_zip_reader_end(&z); return rc;
}
