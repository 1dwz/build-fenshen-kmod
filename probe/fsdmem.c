/*
 * fsdmem - 读目标进程里的 payload 页（验证 payload 是否真的执行过）
 *
 * 用法: ./fsdmem <pid> <addr_hex> [len]
 */
typedef unsigned long u64;

#define SYS_openat     56
#define SYS_read       63
#define SYS_write      64
#define SYS_lseek      62
#define SYS_exit       93
#define AT_FDCWD       (-100)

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

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void puts_(const char *s) { sys_write(1, s, slen(s)); }

static void puthex(u64 v)
{
	char b[19];
	int i = 18;

	b[18] = 0;
	if (!v) { puts_("0"); return; }
	while (v && i > 0) {
		int d = v & 0xf;

		b[--i] = d < 10 ? '0' + d : 'a' + d - 10;
		v >>= 4;
	}
	puts_(&b[i]);
}

static void putdec(long v)
{
	char b[24];
	int i = 23;

	b[23] = 0;
	if (v == 0) { puts_("0"); return; }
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

static char path[64];

static void build_path(long pid)
{
	int n = 0;
	const char *a = "/proc/";
	const char *b = "/mem";

	while (*a) path[n++] = *a++;
	if (pid >= 10000) path[n++] = '0' + (pid / 10000);
	if (pid >= 1000) path[n++] = '0' + ((pid / 1000) % 10);
	if (pid >= 100) path[n++] = '0' + ((pid / 100) % 10);
	if (pid >= 10) path[n++] = '0' + ((pid / 10) % 10);
	path[n++] = '0' + (pid % 10);
	while (*b) path[n++] = *b++;
	path[n] = 0;
}

int cmain(long *sp)
{
	long argc = sp[0];
	char **argv = (char **)&sp[1];
	long pid, addr, len = 168;
	char buf[168];
	long fd, r, i;

	if (argc < 3) {
		puts_("usage: fsdmem <pid> <addr_hex> [len]\n");
		return 1;
	}
	pid = (long)parsehex(argv[1]);
	if (argc >= 3) {
		/* pid 用十进制更直观：再解析一次为十进制 */
		long v = 0;
		const char *s = argv[1];

		while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
		if (v > 0) pid = v;
	}
	addr = parsehex(argv[2]);
	if (argc >= 4) {
		long v = 0;
		const char *s = argv[3];

		while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
		if (v > 0) len = v;
	}
	if (len > 168) len = 168;

	build_path(pid);
	puts_("[mem] open "); puts_(path); puts_("\n");
	fd = sys_openat(AT_FDCWD, path, 2 /* O_RDWR */);
	if (fd < 0) {
		puts_("[mem] open failed "); putdec(fd); puts_("\n");
		return 2;
	}
	sys_lseek(fd, addr, 0);
	r = sys_read(fd, buf, (u64)len);
	puts_("[mem] read rc="); putdec(r); puts_("\n");
	if (r <= 0)
		return 3;

	for (i = 0; i + 8 <= r; i += 8) {
		u64 w;

		__builtin_memcpy(&w, buf + i, 8);
		puts_("  [+"); putdec(i); puts_("] "); puthex(w); puts_("\n");
	}
	return 0;
}
