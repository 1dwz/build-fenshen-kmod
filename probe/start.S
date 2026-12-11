	.text
	.global _start
	.type _start, %function
_start:
	mov	x0, sp
	bl	cmain
	mov	x8, #93			/* exit */
	svc	#0
	.size _start, .-_start
