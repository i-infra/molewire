// Power-loss-safe monotonic counter behind the TAI64N handshake timestamp.
//
// WireGuard servers reject any handshake whose timestamp isn't strictly
// greater than the last one they accepted from that key. With no real-time
// clock, the timestamp is built from a flash-backed counter, so that counter
// must never go backwards, including across a power cut at any instant.
//
// Layout: two flash sectors, each 16 page-sized slots. A new value is
// programmed into the next blank slot (no erase). A sector is erased only
// when the other one holds the current maximum, so a torn erase or a torn
// program can never lose the maximum. The reader takes the largest valid
// record across both sectors. A torn program can only clear bits that should
// have stayed set, so a half-written count reads as >= the intended value:
// also safe, because larger is always acceptable.
//
// Backward compatible with the old single-record format ({MAGIC, count} at
// the start of sector 0, rest of that page arbitrary), so upgraded dongles
// keep their count.
//
// SDK-free (flash access goes through bootcount_flash_t) so the host tests
// can drive it against RAM, including simulated torn writes.

#ifndef BOOTCOUNT_H
#define BOOTCOUNT_H

#include <stdbool.h>
#include <stdint.h>

#define BOOTCOUNT_SECTOR_SIZE 4096u
#define BOOTCOUNT_SLOT_SIZE 256u // one flash page: the program granularity
#define BOOTCOUNT_SLOTS (BOOTCOUNT_SECTOR_SIZE / BOOTCOUNT_SLOT_SIZE)
#define BOOTCOUNT_MAX 0xFFFF0000u // saturate here, well clear of overflow

typedef struct {
  const uint8_t *sector[2]; // read view of each sector (XIP-mapped on device)
  // Return true on success. program writes one whole slot.
  bool (*erase)(int sector, void *ctx);
  bool (*program)(int sector, uint32_t slot, const uint8_t data[BOOTCOUNT_SLOT_SIZE],
                  void *ctx);
  void *ctx;
} bootcount_flash_t;

// Largest valid count stored, 0 if none.
uint32_t bootcount_read(const bootcount_flash_t *f);

// Store max(read) + step (saturating) and return it. If the flash write
// fails, the returned value is still the one the caller should use for this
// boot; *ok (optional) reports whether it was persisted.
uint32_t bootcount_advance(const bootcount_flash_t *f, uint32_t step, bool *ok);

#endif
