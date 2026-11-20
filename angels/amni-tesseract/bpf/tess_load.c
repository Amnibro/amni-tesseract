/* Minimal privileged loader. It attaches observe-only tracepoints, copies an
   inode list into a hash map, and prints ring-buffer events. It refuses any
   LSM section. It does not pin maps, change sysctl, or stay installed. */

#include "tess_event.h"

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>

static volatile sig_atomic_t stop_flag;

static void on_stop(int sig) {
	(void)sig;
	stop_flag = 1;
}

static int handle_event(void *ctx, void *data, size_t size) {
	const struct tess_evt *e = data;
	char comm[17];

	(void)ctx;
	if (size < sizeof(*e))
		return 0;
	memcpy(comm, e->comm, 16);
	comm[16] = 0;
	if (e->kind == TESS_KIND_EXEC) {
		printf("bpf exec pid=%u uid=%u ino=%llu known=%u role=%u lookup_ns=%llu comm=%s\n",
			e->pid, e->uid, (unsigned long long)e->ino, e->known, e->role,
			(unsigned long long)e->lookup_ns, comm);
	} else if (e->kind == TESS_KIND_CONNECT) {
		unsigned int a = e->addr;
		printf("bpf connect pid=%u uid=%u ino=%llu known=%u port=%u addr=%u.%u.%u.%u lookup_ns=%llu comm=%s\n",
			e->pid, e->uid, (unsigned long long)e->ino, e->known, e->port,
			a & 255, (a >> 8) & 255, (a >> 16) & 255, (a >> 24) & 255,
			(unsigned long long)e->lookup_ns, comm);
	}
	fflush(stdout);
	return 0;
}

static int load_inodes(int map_fd, const char *path) {
	FILE *f;
	char line[256];
	int n = 0;

	if (!path || !path[0])
		return 0;
	f = fopen(path, "r");
	if (!f) {
		fprintf(stderr, "loader inodes-open-failed %s\n", path);
		return -1;
	}
	while (fgets(line, sizeof line, f)) {
		unsigned long long ino = 0;
		unsigned int role = 0;
		if (sscanf(line, "%llu %u", &ino, &role) == 2) {
			__u64 key = ino;
			__u32 val = role;
			if (bpf_map_update_elem(map_fd, &key, &val, BPF_ANY) == 0)
				n++;
		}
	}
	fclose(f);
	return n;
}

static int reject_lsm(struct bpf_object *obj) {
	struct bpf_program *prog;

	bpf_object__for_each_program(prog, obj) {
		const char *sec = bpf_program__section_name(prog);
		if (sec && (strncmp(sec, "lsm/", 4) == 0 || strncmp(sec, "lsm.s/", 6) == 0)) {
			fprintf(stderr, "loader refusing LSM section %s\n", sec);
			return -1;
		}
	}
	return 0;
}

int main(int argc, char **argv) {
	const char *obj_path = NULL;
	const char *inodes = NULL;
	int seconds = 2;
	struct bpf_object *obj = NULL;
	struct bpf_program *exec_p;
	struct bpf_program *conn_p;
	struct bpf_map *base;
	struct bpf_map *ring;
	struct bpf_link *exec_l = NULL;
	struct bpf_link *conn_l = NULL;
	struct ring_buffer *rb = NULL;
	int i;
	int err = 0;
	int loaded = 0;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--obj") == 0 && i + 1 < argc)
			obj_path = argv[++i];
		else if (strcmp(argv[i], "--inodes") == 0 && i + 1 < argc)
			inodes = argv[++i];
		else if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc)
			seconds = atoi(argv[++i]);
		else {
			fprintf(stderr, "usage: tess-load --obj FILE [--inodes FILE] [--seconds N]\n");
			return 2;
		}
	}
	if (!obj_path) {
		fprintf(stderr, "usage: tess-load --obj FILE [--inodes FILE] [--seconds N]\n");
		return 2;
	}
	if (seconds < 1)
		seconds = 1;

	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
	obj = bpf_object__open_file(obj_path, NULL);
	if (!obj) {
		fprintf(stderr, "bpf=unavailable open errno=%d\n", errno);
		return 0;
	}
	if (reject_lsm(obj) != 0) {
		bpf_object__close(obj);
		return 2;
	}
	err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "bpf=unavailable load errno=%d\n", errno);
		bpf_object__close(obj);
		return 0;
	}
	exec_p = bpf_object__find_program_by_name(obj, "tess_exec");
	conn_p = bpf_object__find_program_by_name(obj, "tess_connect");
	base = bpf_object__find_map_by_name(obj, "baseline");
	ring = bpf_object__find_map_by_name(obj, "events");
	if (!exec_p || !conn_p || !base || !ring) {
		fprintf(stderr, "bpf=unavailable missing-prog\n");
		bpf_object__close(obj);
		return 0;
	}
	exec_l = bpf_program__attach(exec_p);
	if (!exec_l || libbpf_get_error(exec_l)) {
		fprintf(stderr, "bpf=unavailable attach-exec errno=%d\n", errno);
		bpf_object__close(obj);
		return 0;
	}
	conn_l = bpf_program__attach(conn_p);
	if (!conn_l || libbpf_get_error(conn_l)) {
		fprintf(stderr, "bpf=unavailable attach-connect errno=%d\n", errno);
		bpf_link__destroy(exec_l);
		bpf_object__close(obj);
		return 0;
	}
	if (inodes) {
		int n = load_inodes(bpf_map__fd(base), inodes);
		if (n < 0) {
			bpf_link__destroy(conn_l);
			bpf_link__destroy(exec_l);
			bpf_object__close(obj);
			return 2;
		}
		printf("loader inodes %d\n", n);
	}
	rb = ring_buffer__new(bpf_map__fd(ring), handle_event, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "bpf=unavailable ringbuf errno=%d\n", errno);
		bpf_link__destroy(conn_l);
		bpf_link__destroy(exec_l);
		bpf_object__close(obj);
		return 0;
	}
	signal(SIGINT, on_stop);
	signal(SIGALRM, on_stop);
	printf("loader policy=observe attach=tracepoint deny=never seconds=%d\n", seconds);
	fflush(stdout);
	alarm((unsigned)seconds);
	while (!stop_flag) {
		err = ring_buffer__poll(rb, 200);
		if (err == -EINTR)
			break;
		loaded++;
	}
	printf("loader detached polls=%d blocked=0\n", loaded);
	fflush(stdout);
	ring_buffer__free(rb);
	bpf_link__destroy(conn_l);
	bpf_link__destroy(exec_l);
	bpf_object__close(obj);
	return 0;
}
