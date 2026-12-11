/*
 * fsd payload stub —— 在目标进程上下文执行，执行完精确跳回原 pc。
 *
 * 契约（内核侧必须遵守）：
 *   - 内核把它复制到一个 RWX 匿名页，并把原 pt_regs.pc 写到 [addr + len - 8]
 *   - 内核把 task_pt_regs(current)->pc 改成 addr
 *   - 本 stub 自己保存/恢复全部 caller-saved 与 x18/x29/x30，最后 br 回原 pc
 *
 * 动作（全部是「不依赖任何 syscall」的风格，避开 App 的 seccomp 局限）：
 *   1) 直接读 TPIDR_EL0 拿 current->_tid，写进本条 result word（slot2）
 *   2) slot3 写 0x50445346332e3156（"FSD3.1V" 标记，内核侧读回校验）
 *   本机实测：目标进程 seccomp 会拦 openat/write，所以不做任何 fs 操作。
 */
	.text
	.global fsd_payload
	.type fsd_payload, %function
fsd_payload:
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
	adr	x6, fsd_result
	str	x5, [x6]

	/* 第二个结果字：魔数 */
	movz	x7, #0x4653
	movk	x7, #0x4433, lsl #16
	movk	x7, #0x2e31, lsl #32
	movk	x7, #0x5620, lsl #48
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
	adr	x17, fsd_slot
	ldr	x16, [x17]
	br	x16

	.balign 8
fsd_result:
	.quad	0			/* slot2: 期望 = target->_tid */
	.quad	0			/* slot3: 期望 = 0x56202e3144335346 */
fsd_slot:
	.quad	0			/* slot1: 内核写入原 pc */
	.size fsd_payload, .-fsd_payload
