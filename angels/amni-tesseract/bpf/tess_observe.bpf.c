/* Observe-only tracepoints. Every program returns 0. This file has no LSM
   hook and cannot deny an exec, a connect, or any other operation. */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct inode {
	unsigned long i_ino;
} __attribute__((preserve_access_index));

struct file {
	struct inode *f_inode;
} __attribute__((preserve_access_index));

struct mm_struct {
	struct file *exe_file;
} __attribute__((preserve_access_index));

struct task_struct {
	struct mm_struct *mm;
} __attribute__((preserve_access_index));

struct tess_evt {
	__u64 t_ns;
	__u64 lookup_ns;
	__u64 ino;
	__u32 pid;
	__u32 uid;
	__u32 kind;
	__u32 known;
	__u32 role;
	__u32 port;
	__u32 addr;
	__u32 pad;
	char comm[16];
	char path[64];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u32);
} baseline SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline __u64 current_ino(void) {
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct file *exe;
	struct inode *ino;
	__u64 n = 0;

	exe = BPF_CORE_READ(task, mm, exe_file);
	if (!exe)
		return 0;
	ino = BPF_CORE_READ(exe, f_inode);
	if (!ino)
		return 0;
	n = BPF_CORE_READ(ino, i_ino);
	return n;
}

static __always_inline void fill_common(struct tess_evt *evt, __u32 kind) {
	__u64 ino = current_ino();
	__u32 *role = 0;
	__u64 t0;
	__u64 id;
	__u64 ug;
	int i;

	/* Eight lookups between two clocks. lookup_ns divides that span by 8,
	   so the clock calls are spread across the samples. It is an upper
	   bound on one hash lookup, not a bare probe. */
	t0 = bpf_ktime_get_ns();
	for (i = 0; i < 8; i++)
		role = bpf_map_lookup_elem(&baseline, &ino);
	evt->lookup_ns = (bpf_ktime_get_ns() - t0) / 8;
	id = bpf_get_current_pid_tgid();
	ug = bpf_get_current_uid_gid();
	evt->t_ns = bpf_ktime_get_ns();
	evt->ino = ino;
	evt->pid = (__u32)(id >> 32);
	evt->uid = (__u32)ug;
	evt->kind = kind;
	evt->known = role ? 1 : 0;
	evt->role = role ? *role : 0;
	evt->port = 0;
	evt->addr = 0;
	evt->pad = 0;
	bpf_get_current_comm(evt->comm, sizeof(evt->comm));
}

struct exec_args {
	unsigned short common_type;
	unsigned char common_flags;
	unsigned char common_preempt_count;
	int common_pid;
	__u32 filename_loc;
	int pid;
	int old_pid;
};

SEC("tracepoint/sched/sched_process_exec")
int tess_exec(struct exec_args *ctx) {
	struct tess_evt *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);

	if (!evt)
		return 0;
	__builtin_memset(evt, 0, sizeof(*evt));
	fill_common(evt, 1);
	evt->path[0] = 0;
	bpf_ringbuf_submit(evt, 0);
	return 0;
}

struct connect_args {
	unsigned short common_type;
	unsigned char common_flags;
	unsigned char common_preempt_count;
	int common_pid;
	int syscall_nr;
	int pad;
	unsigned long fd;
	unsigned long uservaddr;
	unsigned long addrlen;
};

SEC("tracepoint/syscalls/sys_enter_connect")
int tess_connect(struct connect_args *ctx) {
	struct tess_evt *evt;
	__u16 family = 0;
	__u16 port_be = 0;
	__u32 addr = 0;

	evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
	if (!evt)
		return 0;
	__builtin_memset(evt, 0, sizeof(*evt));
	fill_common(evt, 2);
	if (ctx->addrlen >= 16 && ctx->uservaddr) {
		bpf_probe_read_user(&family, sizeof(family), (void *)ctx->uservaddr);
		if (family == 2) {
			bpf_probe_read_user(&port_be, sizeof(port_be), (void *)(ctx->uservaddr + 2));
			bpf_probe_read_user(&addr, sizeof(addr), (void *)(ctx->uservaddr + 4));
			evt->port = (__u32)__builtin_bswap16(port_be);
			evt->addr = addr;
		}
	}
	bpf_ringbuf_submit(evt, 0);
	return 0;
}
