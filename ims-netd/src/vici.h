/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/*
 * A small client of charon's vici protocol (strongSwan
 * src/libcharon/plugins/vici/README.md): Debian ships no libvici headers.
 *
 *   packet  = length (u32 BE) | type (u8) | [name len (u8) | name] | message
 *   message = elements: SECTION_START name | SECTION_END |
 *             KEY_VALUE name, value (u16 BE length) |
 *             LIST_START name | LIST_ITEM value (u16) | LIST_END
 *
 * Messages are built with vici_msg and parsed into a tree of vici_node.
 * One connection for commands (request, answer), another for events.
 */
#ifndef IMS_VICI_H
#define IMS_VICI_H

#include <stddef.h>
#include <stdint.h>

#define VICI_SOCKET_DEFAULT "/run/charon.vici"
#define VICI_MAX_PACKET (512 * 1024)

enum vici_type {
	VICI_CMD_REQUEST = 0,
	VICI_CMD_RESPONSE = 1,
	VICI_CMD_UNKNOWN = 2,
	VICI_EVENT_REGISTER = 3,
	VICI_EVENT_UNREGISTER = 4,
	VICI_EVENT_CONFIRM = 5,
	VICI_EVENT_UNKNOWN = 6,
	VICI_EVENT = 7,
};

struct vici_msg {
	uint8_t *buf;
	size_t len, cap;
	int err;                    /* set when a name or value did not fit */
	int depth;
};

void vm_init(struct vici_msg *m);
void vm_free(struct vici_msg *m);
void vm_section(struct vici_msg *m, const char *name);
void vm_end(struct vici_msg *m);
void vm_kv(struct vici_msg *m, const char *name, const char *value);
void vm_kvf(struct vici_msg *m, const char *name, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));
void vm_list(struct vici_msg *m, const char *name);
void vm_item(struct vici_msg *m, const char *value);
void vm_list_end(struct vici_msg *m);

enum vici_node_type { VN_SECTION, VN_VALUE, VN_LIST };

struct vici_node {
	enum vici_node_type type;
	char *name;                 /* "" for list items */
	char *value;                /* VN_VALUE (list items are VN_VALUE) */
	struct vici_node *child;    /* VN_SECTION, VN_LIST */
	struct vici_node *next;
};

/* the root (a VN_SECTION named ""), or NULL on a malformed message */
struct vici_node *vici_parse(const uint8_t *p, size_t len);
void vici_node_free(struct vici_node *n);
/* a direct child of a section by name */
struct vici_node *vn_child(const struct vici_node *sec, const char *name);
/* the value of a key in sec, or NULL */
const char *vn_get(const struct vici_node *sec, const char *name);

/* a connected socket, or -errno */
int vici_connect(const char *path);
int vici_send(int fd, enum vici_type type, const char *name, const struct vici_msg *m);
/*
 * One packet; *payload (malloc'd, the message part) and *name filled in.
 * 0 or -errno (-EPROTO on a malformed packet).
 */
int vici_recv(int fd, uint8_t *type, char name[256], uint8_t **payload, size_t *len);
/* a command: its answer as a tree (*resp), 0 or -errno; -ENOENT = unknown */
int vici_request(int fd, const char *cmd, const struct vici_msg *m, struct vici_node **resp);
/* the same, handing the events streamed meanwhile (list-sa) to cb */
typedef void (*vici_event_cb)(void *arg, const char *event, struct vici_node *msg);
int vici_request_cb(int fd, const char *cmd, const struct vici_msg *m,
	vici_event_cb cb, void *arg, struct vici_node **resp);
/* register for an event on an event connection: 0 or -errno */
int vici_register(int fd, const char *event);

/* "success" = "yes" in an answer; else *errmsg points into resp */
int vici_ok(const struct vici_node *resp, const char **errmsg);

#endif
