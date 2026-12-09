// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This file is a downstream extension and NOT affiliated, endorsed by,
 * or maintained by the official KernelSU developers.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */

#ifndef __H_ARM64_BRANCH_PATCH
#define __H_ARM64_BRANCH_PATCH

#include <linux/version.h>
#include <linux/uaccess.h>
#include <asm/insn.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
#include <asm/text-patching.h>
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
#include <asm/patching.h>
#endif

#if !defined(__aarch64__)
static_assert(1 == 0, "ARM64 only!");
#endif

#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
static_assert(1 == 0, "LE only!");
#endif

/**
 *  arm64_branch_patch - redirect control flow and shit
 *
 *  Fuck notes. I forgot to create 'em.
 *  
 *  tested to work on:
 *	- 3.10 ~ mainline (as of 7.4~)
 *
 *  Changelog:
 *	- Fuck Changelogs. I forgot to create 'em. (2605XX)
 *	- wire up our own b/bl encoder/decoder, might as well use bitfields (261206)
 *
 */

// https://support.arm.com/documentation/ddi0602/2022-12/Base-Instructions/B--Branch-
// https://support.arm.com/documentation/ddi0602/2022-12/Base-Instructions/BL--Branch-with-Link-
/**
 * B/BL encoding (uint32_t):
 *   31 | 30 29 28 27 26 | 25 ........... 0
 *    x |  0  0  1  0  1 |	imm26
 *
 * - 31, 1 for bl, 0 for b
 * - so max distance is 2^25 * 4, signed 26bits imm per insn size, then trim last insn
 */
#define arm64_insn_sz	4
#define arm64_branch_max_delta ((1LL << 25) * 4 - 4)

union arm64_branch {
	uint32_t raw;
	struct {
		uint32_t imm	:26;	// imm26		[25:0]
		uint32_t op2	: 5;	// xxxxx		[30:26], 00101
		uint32_t op1	: 1;	// x			[31], 1 = bl, 0 = b
	};
};

/**
 * these work 1:1 to kernel's API
 * arm64_insn_is_b		aarch64_insn_is_b 
 * arm64_insn_is_bl		aarch64_insn_is_bl 
 * arm64_get_branch_offset	aarch64_get_branch_offset 
 * arm64_insn_gen_branch_imm	aarch64_insn_gen_branch_imm
 */
static bool arm64_insn_is_b(uint32_t insn)
{
	union arm64_branch branch = { .raw = insn };
	if (branch.op1 != 0b0) return false;
	if (branch.op2 != 0b00101) return false;
	return true;
}

static bool arm64_insn_is_bl(uint32_t insn)
{
	union arm64_branch branch = { .raw = insn };
	if (branch.op1 != 0b1) return false;
	if (branch.op2 != 0b00101) return false;
	return true;
}

static int32_t arm64_get_branch_offset(uint32_t insn)
{
	union arm64_branch branch = { .raw = insn };
	int32_t imm26 = branch.imm;

	if (imm26 & (1U << 25))
		imm26 = imm26 - (1 << 26);

	return imm26 * arm64_insn_sz;
}

#define	AARCH64_INSN_BRANCH_NOLINK	0
#define	AARCH64_INSN_BRANCH_LINK	1
static uint32_t	arm64_insn_gen_branch_imm(uintptr_t pc, uintptr_t target, int type)
{
	union arm64_branch new_insn = { .op2 = 0b00101 };
	switch (type) {
	case AARCH64_INSN_BRANCH_LINK:
		new_insn.op1 = 0b1;
		break;
	case AARCH64_INSN_BRANCH_NOLINK:
		new_insn.op1 = 0b0;
		break;
	default: // trap
		return 0xD4200000;
	}

	// now create the imm26, target - pc
	int64_t offset = (int64_t)target - (int64_t)pc;
	if (offset & 0x3)
		return 0xD4200000;

	// this is prechecked by caller, we keep it for future use
	if (offset < -arm64_branch_max_delta || offset >= arm64_branch_max_delta)
		return 0xD4200000;

	union arm64_branch mask = { .raw = ~0U };

	uint32_t imm26 = (uint32_t)(offset / arm64_insn_sz);
	imm26 = imm26 & mask.imm;

	new_insn.imm = imm26;
	return new_insn.raw;
}

/**
 * arm64_branch_patch(): hunt and patch all b or bl insn found within target
 *
 * @target_callsite: callsite on where to start scanning for (ptr / fn_ptr)
 * @target_width: how far to scan for (bytes / ptrdiff)
 * @symbol_addr: symbol being called to look for at the site (fn_ptr)
 * @hook_addr: symbol to redirect "b symbol_addr" to (fn_ptr)
 * @type: branch type to look for. 1: b, 2: bl, 3: b or bl
 *
 * CONTEXT:
 * - do NOT call inside atomic context! (aarch64_insn_patch_text calls stop_machine)
 * - safe to run early or within kernel threads.
 *
 * NOTES:
 * - both symbol_addr and hook_addr must be inside +/-128MB ptrdiff to callsite! else ret -ERANGE
 * - if target bl not found within target_width, ret -ENOENT
 * - returns 0 on success.
 * - preserves instruction type (e.g., 'BL' becomes a 'BL' to the hook, and 'B' becomes a 'B' to the hook).
 * 
 */
#define BRANCH_TYPE_B		1
#define BRANCH_TYPE_BL		2
#define BRANCH_TYPE_B_OR_BL	3
nodiscard static int arm64_branch_patch(uintptr_t target_callsite, ptrdiff_t target_width, uintptr_t symbol_addr, uintptr_t hook_addr, uint8_t type)
{
	if (!target_callsite || !symbol_addr) {
		pr_info("%s: no callsite or symbol addr specified!\n", __func__);
		return -EINVAL;
	}

	might_sleep();

	uintptr_t start_addr = (uintptr_t)target_callsite;
	uintptr_t end_addr = start_addr + target_width;

	ptrdiff_t hook_to_start = (ptrdiff_t)hook_addr - (ptrdiff_t)start_addr;
	ptrdiff_t hook_to_end = (ptrdiff_t)hook_addr - (ptrdiff_t)end_addr;
	if (__builtin_labs(hook_to_start) >= arm64_branch_max_delta || __builtin_labs(hook_to_end) >= arm64_branch_max_delta) {
		pr_info("%s: callsite: 0x%lx ~ 0x%lx hook: 0x%lx out of range!\n", __func__, start_addr, end_addr, hook_addr);
		return -ERANGE;
	}
//	pr_info("%s: scan window start: 0x%lx end: 0x%lx in range to hook: 0x%lx deltas: %ld / %ld \n", __func__, start_addr, end_addr, hook_addr, hook_to_start, hook_to_end);

	uintptr_t curr_addr = start_addr;
	uint32_t raw_instruction; // arm64 wordsize
	unsigned int patched = 0;

start_scan:
	if (curr_addr >= end_addr)
		goto bail;

	if (!!copy_from_kernel_nofault(&raw_instruction, (void *)curr_addr, sizeof(uint32_t)))
		goto step_up;

	// aarch64_insn_is_##abbr, arch/arm64/include/asm/insn.h
	switch (type) {
	case BRANCH_TYPE_BL:
		if (!arm64_insn_is_bl(raw_instruction))
			goto step_up;
		break;
	case BRANCH_TYPE_B:
		if (!arm64_insn_is_b(raw_instruction))
			goto step_up;
		break;
	case BRANCH_TYPE_B_OR_BL:
		if (!arm64_insn_is_bl(raw_instruction) && !arm64_insn_is_b(raw_instruction))
			goto step_up;
		break;
	default:
		return -EINVAL;
	}

	// signed
	long offset = arm64_get_branch_offset(raw_instruction);
	uintptr_t calculated_destination = curr_addr + offset;

	if (calculated_destination != symbol_addr)
		goto step_up;

	pr_info("%s: found call site at 0x%lx w/ .inst 0x%x \n", __func__, curr_addr, raw_instruction);

	ptrdiff_t delta = (ptrdiff_t)hook_addr - (ptrdiff_t)curr_addr;
	if (__builtin_labs(delta) >= arm64_branch_max_delta) {
		__builtin_unreachable(); // see range check above
		pr_info("%s: callsite 0x%lx to hook 0x%lx out of range! (delta: %ld bytes)\n",  __func__, curr_addr, hook_addr, delta);
		return -ERANGE;
	}

	pr_info("%s: callsite: 0x%lx hook: 0x%lx (delta: %ld bytes)\n",  __func__, curr_addr, hook_addr, delta);

	uint32_t insn;
	if (arm64_insn_is_bl(raw_instruction))
		insn = arm64_insn_gen_branch_imm(curr_addr, hook_addr, AARCH64_INSN_BRANCH_LINK);
	else
		insn = arm64_insn_gen_branch_imm(curr_addr, hook_addr, AARCH64_INSN_BRANCH_NOLINK);

	void *arr_addr[] = { (void*)curr_addr };
	uint32_t arr_insn[] = { insn };

	int res = aarch64_insn_patch_text(arr_addr, arr_insn, 1);
	pr_info("%s: callsite: 0x%lx patch result: %d\n", __func__, curr_addr, res);
	if (!res)
		patched++;

step_up:
	curr_addr = curr_addr + sizeof(uint32_t);
	goto start_scan;

bail:
	if (!patched) {
		pr_info("%s: callsite instruction not found!\n", __func__);
		return -ENOENT;
	}

	if (patched > 1)
		pr_info("%s: patch count: %d\n", __func__, patched);
	return 0;
}

#define arm64_b_patch(tgt, width, symaddr, hookaddr)		arm64_branch_patch(tgt, width, symaddr, hookaddr, BRANCH_TYPE_B)
#define arm64_bl_patch(tgt, width, symaddr, hookaddr)		arm64_branch_patch(tgt, width, symaddr, hookaddr, BRANCH_TYPE_BL)
#define arm64_b_or_bl_patch(tgt, width, symaddr, hookaddr)	arm64_branch_patch(tgt, width, symaddr, hookaddr, BRANCH_TYPE_B_OR_BL)

#endif // __H_ARM64_BRANCH_PATCH
