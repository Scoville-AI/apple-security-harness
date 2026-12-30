#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <IOKit/IOKitLib.h>
#include <CoreFoundation/CoreFoundation.h>

static const char *rc(kern_return_t k)
{
	switch (k) {
	case 0:          return "SUCCESS";
	case 0xe00002c7: return "Unsupported";
	case 0xe00002c1: return "NotPrivileged";
	case 0xe00002e2: return "NotPermitted";
	case 0xe00002c5: return "ExclusiveAccess";
	case 0xe00002c2: return "BadArgument";
	case 0xe00002bc: return "Error";
	case 0xe00002d8: return "NoResources";
	case 0xe00002cc: return "NotOpen";
	case 0xe00002eb: return "Offline";
	case 0xe00002be: return "NoMemory";
	default:         return "other";
	}
}

int main(int argc, char **argv)
{
	char line[256];
	int maxtype = (argc > 1) ? atoi(argv[1]) : 0;
	fprintf(stderr, "uid=%d  probing types 0..%d\n", (int)getuid(), maxtype);
	while (fgets(line, sizeof(line), stdin)) {
		line[strcspn(line, "\r\n")] = 0;
		if (!line[0]) continue;
		CFMutableDictionaryRef m = IOServiceMatching(line);
		if (!m) continue;
		io_iterator_t it = IO_OBJECT_NULL;
		if (IOServiceGetMatchingServices(kIOMainPortDefault, m, &it) != KERN_SUCCESS)
			continue;
		io_service_t svc = IOIteratorNext(it);  /* first instance only */
		if (svc) {
			for (int t = 0; t <= maxtype; t++) {
				io_connect_t conn = IO_OBJECT_NULL;
				kern_return_t k = IOServiceOpen(svc, mach_task_self(), t, &conn);
				if (k == KERN_SUCCESS) {
					printf("OPEN      %-46s type=%d\n", line, t);
					IOServiceClose(conn);
				} else if (k != 0xe00002c7) {  /* hide plain Unsupported */
					printf("%-9s %-46s type=%d  (0x%x)\n", rc(k), line, t, k);
				}
				fflush(stdout);
			}
			IOObjectRelease(svc);
		}
		/* drain + release */
		io_service_t s2;
		while ((s2 = IOIteratorNext(it))) IOObjectRelease(s2);
		IOObjectRelease(it);
	}
	return 0;
}
