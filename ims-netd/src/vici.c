/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/* charon's vici protocol (vici.h). */
#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>

#include "vici.h"

enum {
	EL_SECTION_START = 1,
	EL_SECTION_END = 2,
	EL_KEY_VALUE = 3,
	EL_LIST_START = 4,
	EL_LIST_ITEM = 5,
	EL_LIST_END = 6,
};

/* --- building ---------------------------------------------------------- */

void vm_init(struct vici_msg *m)
{
	memset(m, 0, sizeof(*m));
}

void vm_free(struct vici_msg *m)
{
	if (m->buf) {
		explicit_bzero(m->buf, m->cap);
		free(m->buf);
	}
	memset(m, 0, sizeof(*m));
}

static void put(struct vici_msg *m, const void *p, size_t n)
{
	if (m->err)
		return;
	if (m->len + n > VICI_MAX_PACKET - 512) {
		m->err = 1;
		return;
	}
	if (m->len + n > m->cap) {
		size_t cap = m->cap ? m->cap : 1024;
		uint8_t *b;

		while (cap < m->len + n)
			cap *= 2;
		b = malloc(cap);
		if (!b) {
			m->err = 1;
			return;
		}
		if (m->buf) {
			memcpy(b, m->buf, m->len);
			explicit_bzero(m->buf, m->cap);
			free(m->buf);
		}
		m->buf = b;
		m->cap = cap;
	}
	memcpy(m->buf + m->len, p, n);
	m->len += n;
}

static void put_u8(struct vici_msg *m, uint8_t v)
{
	put(m, &v, 1);
}

static void put_name(struct vici_msg *m, const char *name)
{
	size_t n = strlen(name);

	if (n == 0 || n > 255) {
		m->err = 1;
		return;
	}
	put_u8(m, (uint8_t)n);
	put(m, name, n);
}

static void put_value(struct vici_msg *m, const char *v)
{
	size_t n = strlen(v);
	uint16_t be;

	if (n > 0xffff) {
		m->err = 1;
		return;
	}
	be = htons((uint16_t)n);
	put(m, &be, 2);
	put(m, v, n);
}

void vm_section(struct vici_msg *m, const char *name)
{
	put_u8(m, EL_SECTION_START);
	put_name(m, name);
	m->depth++;
}

void vm_end(struct vici_msg *m)
{
	if (m->depth-- <= 0)
		m->err = 1;
	put_u8(m, EL_SECTION_END);
}

void vm_kv(struct vici_msg *m, const char *name, const char *value)
{
	put_u8(m, EL_KEY_VALUE);
	put_name(m, name);
	put_value(m, value);
}

void vm_kvf(struct vici_msg *m, const char *name, const char *fmt, ...)
{
	char buf[512];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n < 0 || (size_t)n >= sizeof(buf)) {
		m->err = 1;
		return;
	}
	vm_kv(m, name, buf);
}

void vm_list(struct vici_msg *m, const char *name)
{
	put_u8(m, EL_LIST_START);
	put_name(m, name);
}

void vm_item(struct vici_msg *m, const char *value)
{
	put_u8(m, EL_LIST_ITEM);
	put_value(m, value);
}

void vm_list_end(struct vici_msg *m)
{
	put_u8(m, EL_LIST_END);
}

/* --- parsing ----------------------------------------------------------- */

struct cursor {
	const uint8_t *p;
	size_t left;
};

static int get_name(struct cursor *c, char **out)
{
	size_t n;

	if (c->left < 1)
		return -1;
	n = c->p[0];
	if (c->left < 1 + n)
		return -1;
	*out = strndup((const char *)c->p + 1, n);
	c->p += 1 + n;
	c->left -= 1 + n;
	return *out ? 0 : -1;
}

static int get_value(struct cursor *c, char **out)
{
	size_t n;

	if (c->left < 2)
		return -1;
	n = (size_t)c->p[0] << 8 | c->p[1];
	if (c->left < 2 + n)
		return -1;
	*out = strndup((const char *)c->p + 2, n);
	c->p += 2 + n;
	c->left -= 2 + n;
	return *out ? 0 : -1;
}

static struct vici_node *node(enum vici_node_type t, char *name)
{
	struct vici_node *n = calloc(1, sizeof(*n));

	if (!n) {
		free(name);
		return NULL;
	}
	n->type = t;
	n->name = name;
	return n;
}

/* the elements of one section (or the root) until its end */
static int parse_section(struct cursor *c, struct vici_node *sec, int depth)
{
	struct vici_node **tail = &sec->child;

	if (depth > 32)
		return -1;
	while (c->left) {
		uint8_t el = c->p[0];
		struct vici_node *n = NULL;
		char *name = NULL;

		c->p++;
		c->left--;
		switch (el) {
		case EL_SECTION_END:
			return depth > 0 ? 0 : -1;
		case EL_SECTION_START:
			if (get_name(c, &name) < 0 || !(n = node(VN_SECTION, name)))
				return -1;
			*tail = n;
			tail = &n->next;
			if (parse_section(c, n, depth + 1) < 0)
				return -1;
			break;
		case EL_KEY_VALUE:
			if (get_name(c, &name) < 0 || !(n = node(VN_VALUE, name)))
				return -1;
			*tail = n;
			tail = &n->next;
			if (get_value(c, &n->value) < 0)
				return -1;
			break;
		case EL_LIST_START: {
			struct vici_node **itail;

			if (get_name(c, &name) < 0 || !(n = node(VN_LIST, name)))
				return -1;
			*tail = n;
			tail = &n->next;
			itail = &n->child;
			for (;;) {
				struct vici_node *it;
				char *empty;

				if (c->left < 1)
					return -1;
				el = c->p[0];
				c->p++;
				c->left--;
				if (el == EL_LIST_END)
					break;
				if (el != EL_LIST_ITEM || !(empty = strdup("")) ||
				    !(it = node(VN_VALUE, empty)))
					return -1;
				*itail = it;
				itail = &it->next;
				if (get_value(c, &it->value) < 0)
					return -1;
			}
			break;
		}
		default:
			return -1;
		}
	}
	return depth == 0 ? 0 : -1;
}

struct vici_node *vici_parse(const uint8_t *p, size_t len)
{
	struct cursor c = { p, len };
	struct vici_node *root = node(VN_SECTION, strdup(""));

	if (!root)
		return NULL;
	if (!root->name || parse_section(&c, root, 0) < 0) {
		vici_node_free(root);
		return NULL;
	}
	return root;
}

void vici_node_free(struct vici_node *n)
{
	while (n) {
		struct vici_node *next = n->next;

		vici_node_free(n->child);
		free(n->name);
		free(n->value);
		free(n);
		n = next;
	}
}

struct vici_node *vn_child(const struct vici_node *sec, const char *name)
{
	if (!sec)
		return NULL;
	for (struct vici_node *n = sec->child; n; n = n->next)
		if (!strcmp(n->name, name))
			return n;
	return NULL;
}

const char *vn_get(const struct vici_node *sec, const char *name)
{
	struct vici_node *n = vn_child(sec, name);

	return n && n->type == VN_VALUE ? n->value : NULL;
}

int vici_ok(const struct vici_node *resp, const char **errmsg)
{
	const char *s = vn_get(resp, "success");

	if (errmsg)
		*errmsg = vn_get(resp, "errmsg");
	return s && !strcmp(s, "yes");
}

/* --- the socket -------------------------------------------------------- */

int vici_connect(const char *path)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	struct timeval tv = { .tv_sec = 10 };
	int fd, e;

	if (strlen(path) >= sizeof(sa.sun_path))
		return -ENAMETOOLONG;
	memcpy(sa.sun_path, path, strlen(path) + 1);
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		e = errno;
		close(fd);
		return -e;
	}
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	return fd;
}

static int write_all(int fd, const void *p, size_t n)
{
	const uint8_t *b = p;

	while (n) {
		ssize_t w = send(fd, b, n, MSG_NOSIGNAL);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			return w < 0 ? -errno : -EIO;
		b += w;
		n -= (size_t)w;
	}
	return 0;
}

static int read_all(int fd, void *p, size_t n)
{
	uint8_t *b = p;

	while (n) {
		ssize_t r = recv(fd, b, n, 0);

		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			return r < 0 ? -errno : -ECONNRESET;
		b += r;
		n -= (size_t)r;
	}
	return 0;
}

int vici_send(int fd, enum vici_type type, const char *name, const struct vici_msg *m)
{
	size_t nlen = name ? strlen(name) : 0;
	size_t mlen = m ? m->len : 0;
	uint8_t hdr[4 + 1 + 1 + 255];
	size_t h = 5;
	uint32_t be;
	int rc;

	if ((m && m->err) || (m && m->depth) || nlen > 255)
		return -EINVAL;
	hdr[4] = (uint8_t)type;
	if (name) {
		hdr[5] = (uint8_t)nlen;
		memcpy(hdr + 6, name, nlen);
		h = 6 + nlen;
	}
	if (h - 4 + mlen > VICI_MAX_PACKET)
		return -EMSGSIZE;
	be = htonl((uint32_t)(h - 4 + mlen));
	memcpy(hdr, &be, 4);
	rc = write_all(fd, hdr, h);
	if (!rc && mlen)
		rc = write_all(fd, m->buf, mlen);
	return rc;
}

static int has_name(uint8_t type)
{
	return type == VICI_CMD_REQUEST || type == VICI_EVENT_REGISTER ||
	       type == VICI_EVENT_UNREGISTER || type == VICI_EVENT;
}

int vici_recv(int fd, uint8_t *type, char name[256], uint8_t **payload, size_t *len)
{
	uint32_t be, n;
	uint8_t *buf;
	size_t off = 1;
	int rc;

	*payload = NULL;
	*len = 0;
	name[0] = 0;
	rc = read_all(fd, &be, 4);
	if (rc)
		return rc;
	n = ntohl(be);
	if (n < 1 || n > VICI_MAX_PACKET)
		return -EPROTO;
	buf = malloc(n);
	if (!buf)
		return -ENOMEM;
	rc = read_all(fd, buf, n);
	if (rc) {
		free(buf);
		return rc;
	}
	*type = buf[0];
	if (has_name(*type)) {
		if (n < 2 || n < 2u + buf[1]) {
			free(buf);
			return -EPROTO;
		}
		memcpy(name, buf + 2, buf[1]);
		name[buf[1]] = 0;
		off = 2 + buf[1];
	}
	*len = n - off;
	memmove(buf, buf + off, *len);
	*payload = buf;
	return 0;
}

int vici_request(int fd, const char *cmd, const struct vici_msg *m, struct vici_node **resp)
{
	return vici_request_cb(fd, cmd, m, NULL, NULL, resp);
}

int vici_request_cb(int fd, const char *cmd, const struct vici_msg *m,
	vici_event_cb cb, void *arg, struct vici_node **resp)
{
	uint8_t type, *p;
	char name[256];
	size_t len;
	int rc;

	*resp = NULL;
	rc = vici_send(fd, VICI_CMD_REQUEST, cmd, m);
	if (rc)
		return rc;
	for (;;) {
		rc = vici_recv(fd, &type, name, &p, &len);
		if (rc)
			return rc;
		if (type == VICI_EVENT) {          /* streamed while the command runs */
			if (cb) {
				struct vici_node *ev = vici_parse(p, len);

				if (ev)
					cb(arg, name, ev);
				vici_node_free(ev);
			}
			free(p);
			continue;
		}
		if (type == VICI_CMD_UNKNOWN) {
			free(p);
			return -ENOENT;
		}
		if (type != VICI_CMD_RESPONSE) {
			free(p);
			return -EPROTO;
		}
		*resp = vici_parse(p, len);
		free(p);
		return *resp ? 0 : -EPROTO;
	}
}

int vici_register(int fd, const char *event)
{
	uint8_t type, *p;
	char name[256];
	size_t len;
	int rc;

	rc = vici_send(fd, VICI_EVENT_REGISTER, event, NULL);
	if (rc)
		return rc;
	rc = vici_recv(fd, &type, name, &p, &len);
	if (rc)
		return rc;
	free(p);
	return type == VICI_EVENT_CONFIRM ? 0 : type == VICI_EVENT_UNKNOWN ? -ENOENT : -EPROTO;
}
