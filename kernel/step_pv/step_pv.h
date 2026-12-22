/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * step_pv.h - Quiescent-point paravirtualization ABI between guest Linux
 *             and the stepvm host VMM.
 */
#ifndef _STEP_PV_H
#define _STEP_PV_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define STEP_PV_MAGIC        0x53544550564d3031ULL /* "STEPVM01" */
#define STEP_PV_VERSION      1U
#define STEP_PV_BITMAP_OFFSET 4096U

#define STEP_PIO_REG_PORT    0x0510
#define STEP_PIO_CMD_PORT    0x0514

#define STEP_CMD_SNAPSHOT    0x00000001U
#define STEP_FLAG_RESTORED   0x00000001U

#define STEP_IOC_MAGIC       'S'
#define STEP_IOC_SNAPSHOT    _IO(STEP_IOC_MAGIC, 0x01)
#define STEP_IOC_REINIT_REG  _IO(STEP_IOC_MAGIC, 0x02)

struct step_pv_header {
	__u64 magic;               /* 0x00: STEP_PV_MAGIC */
	__u32 version;             /* 0x08: 1 */
	__u32 flags;               /* 0x0c: bit 0 = STEP_FLAG_RESTORED (set by Host VMM) */
	__u64 max_pfn;             /* 0x10: guest max_pfn */
	__u32 bitmap_offset;       /* 0x18: 4096 */
	__u32 bitmap_bytes;        /* 0x1c: DIV_ROUND_UP(max_pfn, 8) */
	__u64 snap_seq;            /* 0x20: incremented by guest before each outl(0x514) */
	__u64 free_pages_count;    /* 0x28: total free 4KiB pages marked 1 in bitmap */
	__u64 host_realtime_sec;   /* 0x30: host CLOCK_REALTIME tv_sec (0 = skip) */
	__u64 host_realtime_nsec;  /* 0x38: host CLOCK_REALTIME tv_nsec */
	__u8  fork_entropy[32];    /* 0x40: 32 bytes fresh host CSPRNG seed */
	__u64 restore_generation;  /* 0x60: incremented by Host VMM on commit/checkout/fork */
	__u8  reserved[4096 - 0x68];
};

#endif /* _STEP_PV_H */
