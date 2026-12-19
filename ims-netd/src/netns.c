// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>

#include "netns.h"

static int
ns_path(char *buf, size_t len, const char *dir, const char *name)
{
	int n;

	if (!name || !*name || strchr(name, '/') || !strcmp(name, ".") || !strcmp(name, ".."))
		return -EINVAL;

	n = snprintf(buf, len, "%s/%s", dir ? dir : NETNS_DIR_DEFAULT, name);
	return (n < 0 || (size_t)n >= len) ? -ENAMETOOLONG : 0;
}

/*
 * iproute2 makes the directory a shared mount point, so a netns mounted there
 * is seen in every mount namespace (a service with its own, too). Best
 * effort: inside a test's private mount namespace it may not be possible, and
 * the bind mounts work without it.
 */
static void
dir_make_shared(const char *dir)
{
	if (mount("", dir, "none", MS_SHARED | MS_REC, NULL) == 0)
		return;
	if (errno == EINVAL && mount(dir, dir, "none", MS_BIND | MS_REC, NULL) == 0)
		mount("", dir, "none", MS_SHARED | MS_REC, NULL);
}

int
netns_create(const char *dir, const char *name)
{
	char path[PATH_MAX];
	int rc, fd, status;
	pid_t pid;

	rc = ns_path(path, sizeof(path), dir, name);
	if (rc)
		return rc;

	dir = dir ? dir : NETNS_DIR_DEFAULT;
	if (mkdir(dir, 0755) < 0 && errno != EEXIST)
		return -errno;
	dir_make_shared(dir);

	fd = open(path, O_RDONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0444);
	if (fd < 0)
		return -errno;
	close(fd);

	/* a child makes the netns and mounts it, so this process never leaves
	 * its own one (and keeps no stray reference to the new one) */
	pid = fork();
	if (pid < 0) {
		rc = -errno;
		unlink(path);
		return rc;
	}

	if (pid == 0) {
		if (unshare(CLONE_NEWNET) < 0)
			_exit(errno);
		if (mount("/proc/self/ns/net", path, "none", MS_BIND, NULL) < 0)
			_exit(errno);
		_exit(0);
	}

	while (waitpid(pid, &status, 0) < 0)
		if (errno != EINTR) {
			int e = errno;

			unlink(path);
			return -e;
		}

	if (!WIFEXITED(status) || WEXITSTATUS(status)) {
		unlink(path);
		return WIFEXITED(status) ? -WEXITSTATUS(status) : -ECHILD;
	}

	return 0;
}

int
netns_open(const char *dir, const char *name)
{
	char path[PATH_MAX];
	int rc = ns_path(path, sizeof(path), dir, name);
	int fd;

	if (rc)
		return rc;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	return fd < 0 ? -errno : fd;
}

int
netns_delete(const char *dir, const char *name)
{
	char path[PATH_MAX];
	int rc = ns_path(path, sizeof(path), dir, name);

	if (rc)
		return rc;

	/* the netns itself lives on while a socket or a process holds it */
	if (umount2(path, MNT_DETACH) < 0 && errno != EINVAL && errno != ENOENT)
		return -errno;
	if (unlink(path) < 0 && errno != ENOENT)
		return -errno;

	return 0;
}

int
netns_self(void)
{
	int fd = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC);

	return fd < 0 ? -errno : fd;
}

/* run fn inside nsfd's netns on the calling thread, then come back */
static int
in_netns(int nsfd, int (*fn)(void *), void *arg)
{
	int self, rc;

	self = netns_self();
	if (self < 0)
		return self;

	if (setns(nsfd, CLONE_NEWNET) < 0) {
		rc = -errno;
		close(self);
		return rc;
	}

	rc = fn(arg);

	/* not getting back would leave this thread in the line's netns: every
	 * later socket of the helper would land there. Nothing sane is left. */
	if (setns(self, CLONE_NEWNET) < 0) {
		perror("ims-netd: setns back to the own netns");
		_exit(70);
	}

	close(self);
	return rc;
}

struct sock_args {
	int domain, type, proto;
};

static int
do_socket(void *p)
{
	struct sock_args *a = p;
	int fd = socket(a->domain, a->type | SOCK_CLOEXEC, a->proto);

	return fd < 0 ? -errno : fd;
}

int
netns_socket(int nsfd, int domain, int type, int proto)
{
	struct sock_args a = { domain, type, proto };

	return in_netns(nsfd, do_socket, &a);
}

int
netns_nl_open(int nsfd, int proto)
{
	struct timeval tv = { .tv_sec = 2 };
	int fd = netns_socket(nsfd, AF_NETLINK, SOCK_RAW, proto);

	if (fd >= 0)
		setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	return fd;
}

struct sysctl_args {
	const char *path, *value;
};

static int
do_sysctl(void *p)
{
	struct sysctl_args *a = p;
	char path[PATH_MAX];
	size_t len = strlen(a->value);
	ssize_t n;
	int fd, rc = 0;

	if (snprintf(path, sizeof(path), "/proc/sys/%s", a->path) >= (int)sizeof(path))
		return -ENAMETOOLONG;

	/* /proc/sys/net shows the netns of the opener at open time */
	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;

	n = write(fd, a->value, len);
	if (n < 0)
		rc = -errno;
	else if ((size_t)n != len)
		rc = -EIO;

	close(fd);
	return rc;
}

int
netns_sysctl(int nsfd, const char *path, const char *value)
{
	struct sysctl_args a = { path, value };

	return in_netns(nsfd, do_sysctl, &a);
}
