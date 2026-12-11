/*
 * memread - 读目标进程里的 payload 页（验证 payload 是否真的执行过）
 *
 * 用法: ./memread <pid> <addr_hex> [len]
 */
typedef unsigned long u64;

#define SYS_openat     56
#define SYS_read       63
#define SYS_write      64
#define SYS_lseek      62

static long sc4(long n, long a, long b, long c, long d)
{
	register long x0 asm("x0") = a;
	register long x1 asm("x1") = b;
	register long x2 asm("x2") = c;
	register long x3 asm("x3") = d;
	register long x8 asm("x8") = n;

	asm volatile("svc #0" : "+r"(x0)
		     : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
	return x0;
}

static long sys_write(int fd, const void *b, u64 n) { return sc4(SYS_write, fd, (long)b, n, 0); }
static long sys_openat(int at, const char *p, long f) { return sc4(SYS_openat, at, (long)p, f, 0); }
static long sys_read(int fd, void *b, u64 n) { return sc4(SYS_read, fd, (long)b, n, 0); }
static long sys_lseek(int fd, long off, int wh) { return sc4(SYS_lseek, fd, off, wh, 0); }

/* 以下全部是 in-place 字符串，避免 -nostdlib 下动态初始化器缺失导致空指针 */
static void puts_(char *s) { u64 n = 0; while (s[n]) n++; sys_write(1, s, n); }

static void puthex(char *b, u64 v, int digits)
{
	int i;

	b[digits] = 0;
	for (i = digits - 1; i >= 0; i--) {
		int d = v & 0xf;

		b[i] = d < 10 ? '0' + d : 'a' + d - 10;
		v >>= 4;
	}
	puts_(b);
}

static void putdec(char *b, long v)
{
	int i = 20;

	b[20] = 0;
	if (v == 0) { puts_("0"); return; }
	if (v < 0) { v = -v; }
	while (v && i > 0) { b[--i] = '0' + (v % 10); v /= 10; }
	puts_(&b[i]);
}

static long parsehex(const char *s)
{
	long v = 0;

	while (*s) {
		int d;
		char ch = *s++;

		if (ch >= '0' && ch <= '9') d = ch - '0';
		else if (ch >= 'a' && ch <= 'f') d = ch - 'a' + 10;
		else if (ch >= 'A' && ch <= 'F') d = ch - 'A' + 10;
		else break;
		v = (v << 4) | d;
	}
	return v;
}

static long parsedec(const char *s)
{
	long v = 0;

	while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
	return v;
}

int cmain(long *sp)
{
	long argc = sp[0];
	char **argv = (char **)&sp[1];
	long pid, addr, len = 168;
	char buf[200];
	char num[24];
	char path[48];
	long fd, r, i;
	int n;

	if (argc < 3) {
		puts_("usage: memread <pid> <addr_hex> [len]\n");
		return 1;
	}
	pid = parsedec(argv[1]);
	if (pid <= 0)
		pid = parsehex(argv[1]);
	addr = parsehex(argv[2]);
	if (argc >= 4)
		len = parsedec(argv[3]);
	if (len <= 0 || len > 168)
		len = 168;

	n = 0;
	path[n++] = '/'; path[n++] = 'p'; path[n++] = 'r'; path[n++] = 'o';
	path[n++] = 'c'; path[n++] = '/';
	{
		long v = pid;
		int d = 0, k;

		if (v >= 100000) d = 6;
		else if (v >= 10000) d = 5;
		else if (v >= 1000) d = 4;
		else if (v >= 100) d = 3;
		else if (v >= 10) d = 2;
		else d = 1;
		for (k = d - 1; k >= 0; k--) {
			path[n + k] = '0' + (v % 10);
			v /= 10;
		}
		n += d;
	}
	path[n++] = '/'; path[n++] = 'm'; path[n++] = 'e'; path[n++] = 'm';
	path[n] = 0;

	puts_("memopen "); puts_(path); puts_("\n");
	fd = sys_openat(-100, path, 2);
	if (fd < 0) {
		puts_("open failed "); putdec(num, fd); puts_("\n");
		return 2;
	}
	sys_lseek(fd, addr, 0);
	r = sys_read(fd, buf, (u64)len);
	puts_("read rc="); putdec(num, r); puts_("\n");
	if (r <= 0)
		return 3;

	for (i = 0; i + 8 <= r; i += 8) {
		u64 w;

		__builtin_memcpy(&w, buf + i, 8);
		puts_("  +"); putdec(num, i); puts_(" "); puthex(num, w, 16); puts_("\n");
	}
	return 0;
}
