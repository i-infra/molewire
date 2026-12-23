#include "bootcount.h"

#include <string.h>

#define MAGIC 0x43424757u  // "WGBC", shared with the legacy format
#define MAGIC2 0x32764243u // "CBv2"

static uint32_t rd32(const uint8_t *p) {
  uint32_t v;
  memcpy(&v, p, 4);
  return v;
}

static bool slot_blank(const uint8_t *s) {
  for (unsigned i = 0; i < 16; i++) {
    if (s[i] != 0xFF) {
      return false;
    }
  }
  return true;
}

// Valid record: MAGIC then a count. New records also carry ~count and
// MAGIC2, but the reader doesn't require them: the legacy firmware wrote
// {MAGIC, count} with the rest of the page filled from whatever RAM followed
// (zeros on real boards), so its tail is not reliable. No checksum is needed
// either: a torn program only leaves bits set that should have been cleared,
// so a half-written count reads as >= the intended one, and larger is safe.
static bool slot_valid(const uint8_t *s, uint32_t *count) {
  uint32_t w0 = rd32(s), w1 = rd32(s + 4);
  if (w0 != MAGIC || w1 == 0xFFFFFFFFu) {
    return false;
  }
  *count = w1;
  return true;
}

typedef struct {
  uint32_t max;  // largest valid count in the sector, 0 if none
  int last_used; // highest non-blank slot index, -1 if the sector is blank
} sector_scan_t;

static sector_scan_t scan_sector(const uint8_t *sec) {
  sector_scan_t r = {0, -1};
  for (unsigned i = 0; i < BOOTCOUNT_SLOTS; i++) {
    const uint8_t *s = sec + i * BOOTCOUNT_SLOT_SIZE;
    uint32_t c;
    if (!slot_blank(s)) {
      r.last_used = (int)i;
    }
    if (slot_valid(s, &c) && c > r.max) {
      r.max = c;
    }
  }
  return r;
}

uint32_t bootcount_read(const bootcount_flash_t *f) {
  sector_scan_t a = scan_sector(f->sector[0]);
  sector_scan_t b = scan_sector(f->sector[1]);
  return a.max > b.max ? a.max : b.max;
}

uint32_t bootcount_advance(const bootcount_flash_t *f, uint32_t step, bool *ok) {
  sector_scan_t sc[2] = {scan_sector(f->sector[0]), scan_sector(f->sector[1])};
  int active = sc[1].max > sc[0].max ? 1 : 0;
  uint32_t max = sc[active].max;
  uint32_t next = (max > BOOTCOUNT_MAX - step) ? BOOTCOUNT_MAX : max + step;

  static uint8_t page[BOOTCOUNT_SLOT_SIZE]; // static: may run with IRQs off
  memset(page, 0xFF, sizeof(page));
  uint32_t rec[4] = {MAGIC, next, ~next, MAGIC2};
  memcpy(page, rec, sizeof(rec));

  bool done = false;
  if (max != 0 && sc[active].last_used + 1 < (int)BOOTCOUNT_SLOTS) {
    // Room after the maximum: plain append, no erase anywhere.
    done = f->program(active, (uint32_t)(sc[active].last_used + 1), page, f->ctx);
  } else {
    // Active sector full, or nothing valid stored yet: start over in the
    // other sector. Erasing it is safe because it does not hold the maximum.
    int target = (max != 0) ? 1 - active : 0;
    if (max == 0 && sc[0].last_used >= 0 && sc[1].last_used < 0) {
      target = 1; // sector 0 holds only junk; skip its erase
    }
    if (target == 1 - active && sc[target].last_used < 0) {
      done = f->program(target, 0, page, f->ctx); // already blank
    } else {
      done = f->erase(target, f->ctx) && f->program(target, 0, page, f->ctx);
    }
  }
  if (ok) {
    *ok = done;
  }
  return next;
}
