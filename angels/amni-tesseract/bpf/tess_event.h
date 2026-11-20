#ifndef TESS_EVENT_H
#define TESS_EVENT_H

/* Shared by the observe-only BPF program and the loader.
   Layout is explicit so the two compilers agree. */

struct tess_evt {
	unsigned long long t_ns;
	unsigned long long lookup_ns;
	unsigned long long ino;
	unsigned int pid;
	unsigned int uid;
	unsigned int kind;
	unsigned int known;
	unsigned int role;
	unsigned int port;
	unsigned int addr;
	unsigned int pad;
	char comm[16];
	char path[64];
};

#define TESS_KIND_EXEC 1
#define TESS_KIND_CONNECT 2

#endif
