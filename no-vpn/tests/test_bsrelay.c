#define BSRELAY_NO_MAIN
#include "../bsrelay.c"
#include <assert.h>
static uint16_t csum(const uint8_t *p, size_t n) { uint32_t s = 0; for (size_t i = 0; i + 1 < n; i += 2) s += (p[i] << 8) | p[i + 1]; if (n & 1) s += p[n - 1] << 8; while (s >> 16) s = (s & 0xffff) + (s >> 16); return (uint16_t)~s; }
int main(void) {
  uint8_t pkt[40] = {0x45,0,0,40, 0,1,0x40,0, 64,6,0,0, 192,168,1,23, 10,7,0,1};
  uint16_t c = csum(pkt, 20); pkt[10] = c >> 8; pkt[11] = c & 0xff;
  uint32_t t; inet_pton(AF_INET, "10.7.0.1", &t);
  assert(bsrelay_reflect(pkt, sizeof pkt, t) == 0);
  assert(pkt[12] == 10 && pkt[15] == 1 && pkt[16] == 192 && pkt[19] == 23);
  assert(csum(pkt, 20) == 0);                      // header checksum still valid after the swap
  assert(bsrelay_reflect(pkt, sizeof pkt, t) == -1); // now addressed to the phone: not ours
  uint8_t v6[40] = {0x60}; assert(bsrelay_reflect(v6, sizeof v6, t) == -1);
  uint8_t shortp[10] = {0x45}; assert(bsrelay_reflect(shortp, sizeof shortp, t) == -1);
  puts("bsrelay tests passed"); return 0;
}
