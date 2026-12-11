/*
 * payload stub —— 在目标进程上下文执行，执行完精确跳回原 pc。
 *
 * 契约（内核侧必须遵守）：
 *   - 内核把它复制到一个 RWX 匿名页，并把原 pt_regs.pc 写到 [addr + len - 8]
 *   - 内核把 task_pt_regs(current)->pc 改成 addr
 *   - 本 stub 自己保存/恢复全部 caller-saved 与 x18/x29/x30，最后 br 回原 pc
 *
 * 动作（全部是「不依赖任何 syscall」的风格，避开 App 的 seccomp 局限）：
 *   1) 直接读 TPIDR_EL0 拿 current->_tid，写进本条 result word（slot2）
 *   2) slot3 写一个无意义的校验字（内容不指向任何用途）
 *   本机实测：目标进程 seccomp 会拦 openat/write，所以不做任何 fs 操作。
 */
	.text
	.global mh_payload
	.type mh_payload, %function
mh_payload:
	sub	sp, sp, #(22 * 8)
	stp	x0,  x1,  [sp, #0]
	stp	x2,  x3,  [sp, #16]
	stp	x4,  x5,  [sp, #32]
	stp	x6,  x7,  [sp, #48]
	stp	x8,  x9,  [sp, #64]
	stp	x10, x11, [sp, #80]
	stp	x12, x13, [sp, #96]
	stp	x14, x15, [sp, #112]
	stp	x16, x17, [sp, #128]
	stp	x18, x29, [sp, #144]
	str	x30,      [sp, #160]

	/* TPIDR_EL0 = current->_tid */
	mrs	x5, tpidr_el0
	adr	x6, mh_result
	str	x5, [x6]

	/* 第二个结果字：无意义校验字（刻意不用可读 ASCII） */
	movz	x7, #0x7081
	movk	x7, #0x5E6F, lsl #16
	movk	x7, #0x3C4D, lsl #32
	movk	x7, #0x1A2B, lsl #48
	str	x7, [x6, #8]

	/* 恢复 */
	ldp	x0,  x1,  [sp, #0]
	ldp	x2,  x3,  [sp, #16]
	ldp	x4,  x5,  [sp, #32]
	ldp	x6,  x7,  [sp, #48]
	ldp	x8,  x9,  [sp, #64]
	ldp	x10, x11, [sp, #80]
	ldp	x12, x13, [sp, #96]
	ldp	x14, x15, [sp, #112]
	ldp	x16, x17, [sp, #128]
	ldp	x18, x29, [sp, #144]
	ldr	x30,      [sp, #160]
	add	sp, sp, #(22 * 8)

	/* 跳回原 pc */
	adr	x17, mh_slot
	ldr	x16, [x17]
	br	x16

	.balign 8
mh_result:
	.quad	0			/* slot2: 期望 = target->_tid */
	.quad	0			/* slot3: 期望 = 0x1A2B3C4D5E6F7081 */
mh_slot:
	.quad	0			/* slot1: 内核写入原 pc */
	.size mh_payload, .-mh_payload
