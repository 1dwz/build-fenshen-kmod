/*
 * fsd payload stub —— 在目标进程上下文执行，执行完精确跳回原 pc。
 *
 * 契约（内核侧必须遵守）：
 *   - 内核把它复制到一个 RWX 匿名页，并把原 pt_regs.pc 写到 [addr + len - 8]
 *   - 内核把 task_pt_regs(current)->pc 改成 addr
 *   - 本 stub 自己保存/恢复全部 caller-saved 与 x18/x29/x30，最后 br 回原 pc
 *
 * 动作：在 /sdcard/fsd_hit 写一行 "FSDP\n"（App 有 sdcard 权限），
 *       用于证明「我们的机器码确实在目标进程里跑过」。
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

	/* openat(AT_FDCWD, "/sdcard/fsd_hit", O_WRONLY|O_CREAT|O_TRUNC, 0600) */
	mov	x0, #-100
	adr	x1, fsd_path
	mov	x2, #0x241		/* O_WRONLY|O_CREAT|O_TRUNC */
	mov	x3, #0x180		/* 0600 */
	mov	x8, #56			/* __NR_openat */
	svc	#0
	mov	x4, x0			/* fd（x4 已保存，可安全占用） */

	/* write(fd, "FSDP\n", 5) */
	mov	x0, x4
	adr	x1, fsd_msg
	mov	x2, #5
	mov	x8, #64			/* __NR_write */
	svc	#0

	/* close(fd) */
	mov	x0, x4
	mov	x8, #57			/* __NR_close */
	svc	#0

	/* 恢复寄存器 */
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

	/* 跳回原 pc：slot 固定在本 bin 末尾 8 字节 */
	adr	x17, fsd_slot
	ldr	x16, [x17]
	br	x16

fsd_path:
	.asciz	"/sdcard/fsd_hit"
	.balign 8
fsd_msg:
	.ascii	"FSDP\n"
	.balign 8
fsd_slot:
	.quad	0			/* 内核在此写入原 pc */
	.size fsd_payload, .-fsd_payload
