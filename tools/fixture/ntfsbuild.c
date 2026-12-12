/* ntfsbuild: drive libntfs-3g directly (no FUSE, no root) to populate and
 * delete files on an NTFS image, using the same in-library calls the real
 * ntfs-3g driver uses for create/unlink.
 *
 * Commands on stdin:
 *   mkdir  <ntfs-path>
 *   put    <local-file> <ntfs-path> [offset]
 *   rm     <ntfs-path>
 *   mv     <old-ntfs-path> <new-ntfs-path>   (link then unlink: the on-disk
 *           state a rename leaves, since libntfs exports no file rename)
 *   usn    <local-file> <ntfs-path>          (create the file if needed and set
 *           its named $DATA stream "$J" from the local file: this is how the
 *           change-journal tests put a journal on a volume)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#include <time.h>

#include "types.h"
#include "volume.h"
#include "inode.h"
#include "attrib.h"
#include "dir.h"
#include "unistr.h"
#include "realpath.h"
#include "logging.h"
#include "layout.h"
#include "mft.h"

static ntfs_volume *vol;
static const char *g_image;

static void fail(const char *what, const char *arg)
{
	fprintf(stderr, "FAIL %s [%s]: %s\n", what, arg ? arg : "", strerror(errno));
	exit(1);
}

static void split_path(const char *path, char *dir, char *name)
{
	const char *p = strrchr(path, '/');
	if (!p || p == path) {
		strcpy(dir, "/");
		strcpy(name, p ? p + 1 : path);
	} else {
		size_t n = (size_t)(p - path);
		memcpy(dir, path, n);
		dir[n] = 0;
		strcpy(name, p + 1);
	}
}

static ntfs_inode *open_dir(const char *path)
{
	ntfs_inode *ni = ntfs_pathname_to_inode(vol, NULL, path);
	if (!ni)
		fail("open_dir", path);
	return ni;
}

static ntfschar *ucs(const char *s, int *len)
{
	ntfschar *u = NULL;
	int n = ntfs_mbstoucs(s, &u);
	if (n < 0)
		fail("ntfs_mbstoucs", s);
	*len = n;
	return u;
}


/* libntfs does not refresh $FILE_NAME's cached size fields on our direct
 * ntfs_attr_pwrite path, so write them ourselves: a real Windows volume keeps
 * them in step with $DATA, and stale values would be a misleading forensic
 * artifact. */
static void fix_filename_sizes(ntfs_inode *ni, s64 total, s64 alloc)
{
	ntfs_attr_search_ctx *ctx = ntfs_attr_get_search_ctx(ni, NULL);
	if (!ctx)
		return;
	while (!ntfs_attr_lookup(AT_FILE_NAME, AT_UNNAMED, 0, 0, 0, NULL, 0, ctx)) {
		FILE_NAME_ATTR *fn = (FILE_NAME_ATTR *)((u8 *)ctx->attr +
				le16_to_cpu(ctx->attr->value_offset));
		if (le32_to_cpu(fn->file_attributes) & FILE_ATTR_I30_INDEX_PRESENT)
			continue;
		fn->data_size = cpu_to_sle64(total);
		fn->allocated_size = cpu_to_sle64(alloc);
	}
	ntfs_attr_put_search_ctx(ctx);
	ntfs_inode_mark_dirty(ni);
}

static void do_mkdir(const char *path)
{
	char dir[1024], name[512];
	int nlen;
	split_path(path, dir, name);
	ntfs_inode *d = open_dir(dir);
	ntfschar *u = ucs(name, &nlen);
	ntfs_inode *ni = ntfs_create(d, 0, u, (u8)nlen, S_IFDIR);
	if (!ni)
		fail("ntfs_create(dir)", path);
	if (ntfs_inode_sync(d))
		fail("sync parent dir", path);
	if (ntfs_inode_close(ni))
		fail("close(dir)", path);
	ntfs_inode_close(d);
	free(u);
	printf("mkdir %s\n", path);
}

static void do_put(const char *local, const char *path, long long off)
{
	char dir[1024], name[512];
	int nlen;
	FILE *f = fopen(local, "rb");
	if (!f)
		fail("open local", local);
	fseek(f, 0, SEEK_END);
	long long sz = ftell(f);
	fseek(f, 0, SEEK_SET);
	unsigned char *buf = malloc(sz ? (size_t)sz : 1);
	if (sz && fread(buf, 1, (size_t)sz, f) != (size_t)sz)
		fail("read local", local);
	fclose(f);

	split_path(path, dir, name);
	ntfs_inode *d = open_dir(dir);
	ntfschar *u = ucs(name, &nlen);
	ntfs_inode *ni = ntfs_create(d, 0, u, (u8)nlen, S_IFREG);
	if (!ni)
		fail("ntfs_create(file)", path);
	ntfs_attr *na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (!na)
		fail("ntfs_attr_open(DATA)", path);
	if (off > 0) {
		if (ntfs_attr_truncate(na, off + sz))
			fail("truncate", path);
	}
	if (sz) {
		s64 w = ntfs_attr_pwrite(na, off, sz, buf);
		if (w != sz)
			fail("pwrite", path);
	}
	ntfs_attr_close(na);
	{
		s64 total = off + sz;
		ni->data_size = total;
		ni->allocated_size = (total > 700)
			? ((total + vol->cluster_size - 1) / vol->cluster_size) * vol->cluster_size
			: total;
		fix_filename_sizes(ni, ni->data_size, ni->allocated_size);
	}
	if (ntfs_inode_sync(d))
		fail("sync parent dir", path);
	if (ntfs_inode_close(ni))
		fail("close(file)", path);
	ntfs_inode_close(d);
	free(u);
	free(buf);
	printf("put %s %s @%lld (%lld bytes)\n", local, path, off, sz);
}

static void do_rm(const char *path)
{
	char dir[1024], name[512];
	int nlen;
	split_path(path, dir, name);
	ntfs_inode *d = open_dir(dir);
	ntfs_inode *ni = ntfs_pathname_to_inode(vol, NULL, path);
	if (!ni)
		fail("open file for rm", path);
	ntfschar *u = ucs(name, &nlen);
	/* ntfs_delete closes both inodes itself (see libntfs-3g/dir.c). */
	if (ntfs_delete(vol, path, ni, d, u, (u8)nlen))
		fail("ntfs_delete", path);
	free(u);
	printf("rm %s\n", path);
}


static void do_append(const char *local, const char *path, long long off)
{
	FILE *f = fopen(local, "rb");
	if (!f)
		fail("open local", local);
	fseek(f, 0, SEEK_END);
	long long sz = ftell(f);
	fseek(f, 0, SEEK_SET);
	unsigned char *buf = malloc(sz ? (size_t)sz : 1);
	if (sz && fread(buf, 1, (size_t)sz, f) != (size_t)sz)
		fail("read local", local);
	fclose(f);
	ntfs_inode *ni = ntfs_pathname_to_inode(vol, NULL, path);
	if (!ni)
		fail("open for append", path);
	ntfs_attr *na = ntfs_attr_open(ni, AT_DATA, AT_UNNAMED, 0);
	if (!na)
		fail("attr_open for append", path);
	if (ntfs_attr_truncate(na, off + sz))
		fail("append truncate", path);
	s64 w = ntfs_attr_pwrite(na, off, sz, buf);
	if (w != sz)
		fail("append pwrite", path);
	ntfs_attr_close(na);
	{
		s64 total = off + sz;
		ni->data_size = total;
		ni->allocated_size = ((total + vol->cluster_size - 1) / vol->cluster_size) * vol->cluster_size;
		fix_filename_sizes(ni, ni->data_size, ni->allocated_size);
	}
	if (ntfs_inode_close(ni))
		fail("append close", path);
	free(buf);
	printf("append %s %s @%lld (%lld bytes)\n", local, path, off, sz);
}

/* A move: the file keeps its MFT record, takes a new $FILE_NAME with a new
 * parent, and loses the old name. That is the state a rename leaves behind. */
static void do_mv(const char *oldp, const char *newp)
{
	char odir[1024], oname[512], ndir[1024], nname[512];
	int nl;
	split_path(oldp, odir, oname);
	split_path(newp, ndir, nname);
	ntfs_inode *ni = ntfs_pathname_to_inode(vol, NULL, oldp);
	if (!ni)
		fail("open for mv", oldp);
	ntfs_inode *nd = open_dir(ndir);
	ntfschar *nu = ucs(nname, &nl);
	if (ntfs_link(ni, nd, nu, (u8)nl))
		fail("ntfs_link", newp);
	if (ntfs_inode_sync(nd))
		fail("sync new dir", newp);
	ntfs_inode_close(nd);
	ntfs_inode_close(ni);
	free(nu);

	/* unlink the old name */
	ntfs_inode *d = open_dir(odir);
	ntfs_inode *old = ntfs_pathname_to_inode(vol, NULL, oldp);
	if (!old)
		fail("reopen for mv", oldp);
	int ol;
	ntfschar *ou = ucs(oname, &ol);
	if (ntfs_delete(vol, oldp, old, d, ou, (u8)ol))
		fail("ntfs_delete(old name)", oldp);
	free(ou);
	printf("mv %s %s\n", oldp, newp);
}

/* Put bytes into a named $DATA stream, creating the file when it is absent.
 * The change journal is exactly this: $Extend\$UsnJrnl with a stream called
 * "$J". Writing it here means the recovery code reads a real journal out of a
 * real volume instead of being handed a buffer by a test. */
static void do_usn(const char *local, const char *path)
{
	char dir[1024], name[512];
	int nlen, unlen = 0;
	FILE *f = fopen(local, "rb");
	if (!f)
		fail("open local", local);
	fseek(f, 0, SEEK_END);
	long long sz = ftell(f);
	fseek(f, 0, SEEK_SET);
	unsigned char *buf = malloc(sz ? (size_t)sz : 1);
	if (sz && fread(buf, 1, (size_t)sz, f) != (size_t)sz)
		fail("read local", local);
	fclose(f);

	split_path(path, dir, name);
	ntfs_inode *d = open_dir(dir);
	ntfschar *u = ucs(name, &nlen);
	ntfs_inode *ni = ntfs_pathname_to_inode(vol, NULL, path);
	if (!ni) {
		ni = ntfs_create(d, FILE_ATTR_HIDDEN | FILE_ATTR_SYSTEM, u,
				(u8)nlen, S_IFREG);
		if (!ni)
			fail("ntfs_create(usn)", path);
	}
	ntfschar *uname = NULL;
	unlen = ntfs_mbstoucs("$J", &uname);
	if (unlen < 0)
		fail("ntfs_mbstoucs($J)", path);
	ntfs_attr *na = ntfs_attr_open(ni, AT_DATA, uname, unlen);
	if (na) {
		ntfs_attr_close(na);
	} else if (ntfs_attr_add(ni, AT_DATA, uname, (u8)unlen, NULL, sz)) {
		fail("ntfs_attr_add($J)", path);
	}
	na = ntfs_attr_open(ni, AT_DATA, uname, unlen);
	if (!na)
		fail("ntfs_attr_open($J)", path);
	if (ntfs_attr_truncate(na, sz))
		fail("truncate($J)", path);
	s64 w = sz ? ntfs_attr_pwrite(na, 0, sz, buf) : 0;
	if (sz && w != sz)
		fail("pwrite($J)", path);
	ntfs_attr_close(na);
	ntfs_inode_mark_dirty(ni);
	if (ntfs_inode_sync(ni))
		fail("sync($J)", path);
	if (ntfs_inode_sync(d))
		fail("sync parent dir", path);
	if (ntfs_inode_close(ni))
		fail("close(usn)", path);
	ntfs_inode_close(d);
	free(uname);
	free(u);
	free(buf);
	printf("usn %s %s (%lld bytes into $J)\n", local, path, sz);
}

static void run_command(const char *line_in)
{
	char line[4096];
	strncpy(line, line_in, sizeof line - 1);
	line[sizeof line - 1] = 0;
	char *nl = strchr(line, '\n');
	if (nl)
		*nl = 0;
	if (!line[0] || line[0] == '#')
		return;
	char cmd[32], a[2048], b[2048];
	long long off = 0;
	if (sscanf(line, "%31s", cmd) != 1)
		return;
	/* Fresh mount per command: libntfs keeps inode caches, and a stale
	 * cached directory inode would be written back over newer metadata. */
	vol = ntfs_mount(g_image, NTFS_MNT_NONE);
	if (!vol)
		fail("ntfs_mount", g_image);
	if (!strcmp(cmd, "mkdir")) {
		if (sscanf(line, "%*s %2047s", a) != 1)
			fail("parse mkdir", line);
		do_mkdir(a);
	} else if (!strcmp(cmd, "put")) {
		if (sscanf(line, "%*s %2047s %2047s %lld", a, b, &off) < 2)
			fail("parse put", line);
		do_put(a, b, off);
	} else if (!strcmp(cmd, "append")) {
		if (sscanf(line, "%*s %2047s %2047s %lld", a, b, &off) < 3)
			fail("parse append", line);
		do_append(a, b, off);
	} else if (!strcmp(cmd, "rm")) {
		if (sscanf(line, "%*s %2047s", a) != 1)
			fail("parse rm", line);
		do_rm(a);
	} else if (!strcmp(cmd, "mv")) {
		if (sscanf(line, "%*s %2047s %2047s", a, b) != 2)
			fail("parse mv", line);
		do_mv(a, b);
	} else if (!strcmp(cmd, "usn")) {
		if (sscanf(line, "%*s %2047s %2047s", a, b) != 2)
			fail("parse usn", line);
		do_usn(a, b);
	} else {
		fprintf(stderr, "unknown command %s\n", cmd);
		exit(2);
	}
	if (ntfs_umount(vol, FALSE))
		fail("ntfs_umount", g_image);
	vol = NULL;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: %s <image>\n", argv[0]);
		return 2;
	}
	ntfs_log_set_handler(ntfs_log_handler_null);
	g_image = argv[1];
	char line[4096];
	while (fgets(line, sizeof line, stdin))
		run_command(line);
	printf("OK\n");
	return 0;
}
