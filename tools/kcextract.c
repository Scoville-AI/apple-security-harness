#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <compression.h>

/* IMG4 -> IM4P(krnl) -> LZFSE ("bvx2") payload -> Mach-O fileset */
int main(int argc, char **argv)
{
	if (argc < 3) { fprintf(stderr, "usage: kcextract <kernelcache> <out>\n"); return 2; }
	FILE *f = fopen(argv[1], "rb");
	if (!f) { perror("open"); return 1; }
	fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
	unsigned char *buf = malloc(sz);
	if (fread(buf, 1, sz, f) != (size_t)sz) { perror("read"); return 1; }
	fclose(f);

	/* locate the lzfse stream */
	long off = -1;
	for (long i = 0; i + 4 < sz; i++) {
		if (!memcmp(buf + i, "bvx2", 4)) { off = i; break; }
	}
	if (off < 0) { fprintf(stderr, "no bvx2 magic found\n"); return 1; }
	fprintf(stderr, "lzfse stream at file offset 0x%lx (%ld bytes to EOF)\n", off, sz - off);

	size_t cap = 512u * 1024u * 1024u;   /* generous */
	unsigned char *out = malloc(cap);
	if (!out) { fprintf(stderr, "malloc failed\n"); return 1; }

	size_t n = compression_decode_buffer(out, cap, buf + off, (size_t)(sz - off),
	                                     NULL, COMPRESSION_LZFSE);
	if (n == 0) { fprintf(stderr, "lzfse decode failed\n"); return 1; }
	fprintf(stderr, "decompressed %zu bytes (%.1f MB)\n", n, n / 1048576.0);
	fprintf(stderr, "first bytes: %02x %02x %02x %02x\n", out[0], out[1], out[2], out[3]);

	FILE *o = fopen(argv[2], "wb");
	if (!o) { perror("out"); return 1; }
	fwrite(out, 1, n, o);
	fclose(o);
	return 0;
}
