/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * ims-pcscf: the P-CSCF addresses an ePDG hands out in IKEv2 configuration
 * attributes (RFC 7651), requested for asterisk-ims' connections and
 * published for ims-netd, one state file per IKE_SA.
 *
 * Why not strongSwan's p-cscf plugin: Debian does not build it, and it only
 * logs the addresses ("received P-CSCF server IP"), which wwand-ims parses
 * out of charon's log. Here they go to a file ims-netd reads once vici
 * reports the IKE_SA up:
 *
 *   <state_dir>/<connection>-<IKE_SA unique id>   one address per line
 *
 * written atomically on every attribute received, removed when the IKE_SA
 * releases its attributes. charon handles the attributes before the IKE_SA
 * is reported up, so the file is complete by then; a restarted ims-netd
 * finds the current SA's file again. An IKE rekey hands the attributes to
 * the new IKE_SA without handling them again (ike_sa.c inherit_post): our
 * ike_rekey listener moves the entry and renames the file to the new id.
 *
 * strongswan.conf (one setting per line; strongswan/conf/ims-pcscf.conf):
 *
 *   charon.plugins.ims-pcscf.load = yes
 *   charon.plugins.ims-pcscf.connection_prefix = asterisk-ims   (default)
 *   charon.plugins.ims-pcscf.state_dir = /run/strongswan-ims/pcscf (default)
 *   charon.plugins.ims-pcscf.group = ims-netd   (default; the group the
 *       directory and files get, for ims-netd's own user; none: root's)
 *
 * Requested per address family the connection asked a virtual IP for, as
 * strongSwan's p-cscf does (an ePDG answers P-CSCFs of the inner families).
 *
 * The request logic (create_attribute_enumerator) follows strongSwan's
 * p-cscf plugin: Copyright (C) 2016 Tobias Brunner, Copyright (C) secunet
 * Security Networks AG, GPL-2.0-or-later.
 * Copyright (C) 2026 André Valentin <avalentin@marcant.net>
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <dirent.h>
#include <grp.h>

#include <daemon.h>
#include <attributes/attribute_handler.h>
#include <bus/listeners/listener.h>
#include <collections/hashtable.h>
#include <collections/linked_list.h>
#include <networking/host.h>
#include <threading/mutex.h>
#include <plugins/plugin.h>
#include <utils/debug.h>

#define DEFAULT_PREFIX "asterisk-ims"
#define DEFAULT_STATE_DIR "/run/strongswan-ims/pcscf"
#define DEFAULT_GROUP "ims-netd"

typedef struct {
	char *name;              /* the IKE_SA's connection name */
	linked_list_t *servers;  /* host_t*, in the order received */
} sa_entry_t;

/* strongSwan's METHOD() casts the interface pointer to the private type:
 * each interface must be the first member of its own struct */
typedef struct {
	attribute_handler_t handler;
	char *prefix;
	char *state_dir;
	hashtable_t *sas;        /* IKE_SA unique id (uintptr_t) -> sa_entry_t */
	mutex_t *lock;
} private_ims_pcscf_t;

typedef struct {
	listener_t listener;
	private_ims_pcscf_t *h;
} private_ims_pcscf_listener_t;

typedef struct {
	plugin_t plugin;
	private_ims_pcscf_t *h;
	private_ims_pcscf_listener_t *l;
} private_ims_pcscf_plugin_t;

static bool
ours(private_ims_pcscf_t *this, const char *name)
{
	return name && *this->prefix && strncmp(name, this->prefix, strlen(this->prefix)) == 0;
}

/* connection names end up in file names: only these characters */
static bool
name_ok(const char *name)
{
	const char *p;

	if (!name || !*name || name[0] == '.')
		return FALSE;
	for (p = name; *p; p++)
		if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
		      (*p >= '0' && *p <= '9') || *p == '-' || *p == '_' || *p == '.'))
			return FALSE;
	return TRUE;
}

static bool
host_str(host_t *h, char *buf, size_t len)
{
	chunk_t a = h->get_address(h);

	return inet_ntop(h->get_family(h), a.ptr, buf, len) != NULL;
}

/* write <dir>/<name>-<id> anew (atomically), or remove it when empty */
static void
publish(private_ims_pcscf_t *this, sa_entry_t *e, uint32_t id)
{
	char path[512], tmp[512], addr[INET6_ADDRSTRLEN];
	enumerator_t *en;
	host_t *h;
	FILE *f;
	int fd;

	if (snprintf(path, sizeof(path), "%s/%s-%u", this->state_dir, e->name, id) >= (int)sizeof(path) ||
	    snprintf(tmp, sizeof(tmp), "%s/.%s-%u.tmp", this->state_dir, e->name, id) >= (int)sizeof(tmp))
	{
		DBG1(DBG_CFG, "ims-pcscf: state path too long for '%s'", e->name);
		return;
	}

	if (e->servers->get_count(e->servers) == 0)
	{
		if (unlink(path) < 0 && errno != ENOENT)
			DBG1(DBG_CFG, "ims-pcscf: removing %s failed: %s", path, strerror(errno));
		return;
	}

	/* the group comes from the directory (setgid, plugin_cb): charon has
	 * dropped CAP_CHOWN by now */
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
	f = fd < 0 ? NULL : fdopen(fd, "w");
	if (!f)
	{
		DBG1(DBG_CFG, "ims-pcscf: writing %s failed: %s", tmp, strerror(errno));
		if (fd >= 0)
			close(fd);
		return;
	}

	en = e->servers->create_enumerator(e->servers);
	while (en->enumerate(en, &h))
		if (host_str(h, addr, sizeof(addr)))
			fprintf(f, "%s\n", addr);
	en->destroy(en);

	if (fflush(f) != 0 || fsync(fileno(f)) != 0)
		DBG1(DBG_CFG, "ims-pcscf: writing %s failed: %s", tmp, strerror(errno));
	fclose(f);

	if (rename(tmp, path) < 0)
	{
		DBG1(DBG_CFG, "ims-pcscf: renaming to %s failed: %s", path, strerror(errno));
		unlink(tmp);
	}
}

static bool
state_path(private_ims_pcscf_t *this, char *buf, size_t len, const char *name, uint32_t id)
{
	return snprintf(buf, len, "%s/%s-%u", this->state_dir, name, id) < (int)len;
}

/* an IKE rekey: the attributes move to the new IKE_SA, so do we */
METHOD(listener_t, ike_rekey, bool,
	private_ims_pcscf_listener_t *l, ike_sa_t *old, ike_sa_t *new)
{
	private_ims_pcscf_t *this = l->h;
	uint32_t oid = old->get_unique_id(old), nid = new->get_unique_id(new);
	char from[512], to[512];
	sa_entry_t *e;

	this->lock->lock(this->lock);
	e = this->sas->remove(this->sas, (void *)(uintptr_t)oid);
	if (e)
	{
		this->sas->put(this->sas, (void *)(uintptr_t)nid, e);
		if (state_path(this, from, sizeof(from), e->name, oid) &&
		    state_path(this, to, sizeof(to), e->name, nid) &&
		    rename(from, to) < 0)
		{
			DBG1(DBG_CFG, "ims-pcscf: renaming %s failed: %s, writing it anew",
				 from, strerror(errno));
			unlink(from);
			publish(this, e, nid);
		}
		DBG1(DBG_CFG, "ims-pcscf: %s P-CSCFs follow the rekey [%u] -> [%u]",
			 e->name, oid, nid);
	}
	this->lock->unlock(this->lock);
	return TRUE;
}

CALLBACK(host_equals, bool,
	host_t *a, va_list args)
{
	host_t *b;

	VA_ARGS_VGET(args, b);
	return a->ip_equals(a, b);
}

static host_t *
server_of(configuration_attribute_type_t type, chunk_t data)
{
	switch (type)
	{
		case P_CSCF_IP4_ADDRESS:
			return host_create_from_chunk(AF_INET, data, 0);
		case P_CSCF_IP6_ADDRESS:
			return host_create_from_chunk(AF_INET6, data, 0);
		default:
			return NULL;
	}
}

METHOD(attribute_handler_t, handle, bool,
	private_ims_pcscf_t *this, ike_sa_t *ike_sa,
	configuration_attribute_type_t type, chunk_t data)
{
	uint32_t id = ike_sa->get_unique_id(ike_sa);
	char *name = ike_sa->get_name(ike_sa);
	sa_entry_t *e;
	host_t *server;

	if (type != P_CSCF_IP4_ADDRESS && type != P_CSCF_IP6_ADDRESS)
		return FALSE;
	if (!ours(this, name))
		return FALSE;

	server = server_of(type, data);
	if (!server)
	{
		DBG1(DBG_CFG, "ims-pcscf: received an invalid P-CSCF address");
		return FALSE;
	}
	if (!name_ok(name))
	{
		DBG1(DBG_CFG, "ims-pcscf: connection name '%s' not usable in a file name", name);
		server->destroy(server);
		return FALSE;
	}

	DBG1(DBG_CFG, "ims-pcscf: %s[%u] P-CSCF %H", name, id, server);

	this->lock->lock(this->lock);
	e = this->sas->get(this->sas, (void *)(uintptr_t)id);
	if (!e)
	{
		INIT(e,
			.name = strdup(name),
			.servers = linked_list_create(),
		);
		this->sas->put(this->sas, (void *)(uintptr_t)id, e);
	}
	if (e->servers->find_first(e->servers, host_equals, NULL, server))
		server->destroy(server);
	else
		e->servers->insert_last(e->servers, server);
	publish(this, e, id);
	this->lock->unlock(this->lock);

	return TRUE;
}

METHOD(attribute_handler_t, release, void,
	private_ims_pcscf_t *this, ike_sa_t *ike_sa,
	configuration_attribute_type_t type, chunk_t data)
{
	uint32_t id = ike_sa->get_unique_id(ike_sa);
	sa_entry_t *e;
	host_t *server, *found;

	server = server_of(type, data);
	if (!server)
		return;

	this->lock->lock(this->lock);
	e = this->sas->get(this->sas, (void *)(uintptr_t)id);
	if (e && e->servers->find_first(e->servers, host_equals, (void **)&found, server))
	{
		e->servers->remove(e->servers, found, NULL);
		found->destroy(found);
		publish(this, e, id);
		if (e->servers->get_count(e->servers) == 0)
		{
			this->sas->remove(this->sas, (void *)(uintptr_t)id);
			e->servers->destroy(e->servers);
			free(e->name);
			free(e);
		}
	}
	this->lock->unlock(this->lock);
	server->destroy(server);
}

typedef struct {
	enumerator_t public;
	bool request_ipv4;
	bool request_ipv6;
} attr_enumerator_t;

METHOD(enumerator_t, enumerate_attrs, bool,
	attr_enumerator_t *this, va_list args)
{
	configuration_attribute_type_t *type;
	chunk_t *data;

	VA_ARGS_VGET(args, type, data);
	if (this->request_ipv4)
	{
		*type = P_CSCF_IP4_ADDRESS;
		*data = chunk_empty;
		this->request_ipv4 = FALSE;
		return TRUE;
	}
	if (this->request_ipv6)
	{
		*type = P_CSCF_IP6_ADDRESS;
		*data = chunk_empty;
		this->request_ipv6 = FALSE;
		return TRUE;
	}
	return FALSE;
}

CALLBACK(is_family, bool,
	host_t *host, va_list args)
{
	int family;

	VA_ARGS_VGET(args, family);
	return host->get_family(host) == family;
}

METHOD(attribute_handler_t, create_attribute_enumerator, enumerator_t *,
	private_ims_pcscf_t *this, ike_sa_t *ike_sa, linked_list_t *vips)
{
	attr_enumerator_t *en;

	if (ike_sa->get_version(ike_sa) == IKEV1 || !ours(this, ike_sa->get_name(ike_sa)))
		return enumerator_create_empty();

	INIT(en,
		.public = {
			.enumerate = enumerator_enumerate_default,
			.venumerate = _enumerate_attrs,
			.destroy = (void *)free,
		},
		.request_ipv4 = vips->find_first(vips, is_family, NULL, AF_INET),
		.request_ipv6 = vips->find_first(vips, is_family, NULL, AF_INET6),
	);
	return &en->public;
}

/*
 * A file of ours: "<prefix>...-<digits>", or its ".<prefix>...-<digits>.tmp";
 * anything else in state_dir (a mistyped state_dir = /run) stays.
 */
static bool
ours_file(private_ims_pcscf_t *this, const char *n)
{
	const char *dash, *p, *end;
	size_t len = strlen(n);
	bool tmp = n[0] == '.';

	if (tmp)
	{
		n++;
		len--;
		if (len < 4 || strcmp(n + len - 4, ".tmp"))
			return FALSE;
		len -= 4;
	}
	if (!ours(this, n) || !name_ok(n))
		return FALSE;
	end = n + len;
	dash = NULL;
	for (p = n; p < end; p++)
		if (*p == '-')
			dash = p;
	if (!dash || dash + 1 == end)
		return FALSE;
	for (p = dash + 1; p < end; p++)
		if (*p < '0' || *p > '9')
			return FALSE;
	return TRUE;
}

/* files of a previous charon: none of those IKE_SAs exist any more */
static void
clear_state_dir(private_ims_pcscf_t *this)
{
	char path[512];
	struct dirent *d;
	DIR *dir;

	dir = opendir(this->state_dir);
	if (!dir)
		return;
	while ((d = readdir(dir)))
	{
		if (!ours_file(this, d->d_name))
			continue;
		if (snprintf(path, sizeof(path), "%s/%s", this->state_dir, d->d_name) < (int)sizeof(path))
			unlink(path);
	}
	closedir(dir);
}

static bool
state_mkdir(const char *dir)
{
	char buf[512], *p;

	if (snprintf(buf, sizeof(buf), "%s", dir) >= (int)sizeof(buf))
		return FALSE;
	for (p = buf + 1; *p; p++)
	{
		if (*p != '/')
			continue;
		*p = 0;
		if (mkdir(buf, 0755) < 0 && errno != EEXIST)
			return FALSE;
		*p = '/';
	}
	return mkdir(buf, 0750) == 0 || errno == EEXIST;
}

static bool
plugin_cb(private_ims_pcscf_plugin_t *plugin, plugin_feature_t *feature, bool reg, void *cb_data)
{
	private_ims_pcscf_t *this = plugin->h;

	if (reg)
	{
		char *group = lib->settings->get_str(lib->settings,
			"%s.plugins.ims-pcscf.group", DEFAULT_GROUP, lib->ns);
		struct group *g = group && *group ? getgrnam(group) : NULL;

		if (!state_mkdir(this->state_dir))
		{
			DBG1(DBG_CFG, "ims-pcscf: cannot create %s: %s", this->state_dir, strerror(errno));
			return FALSE;
		}
		/* no such group (ims-netd not installed): root's, as before. The
		 * directory setgid, so that its files get the group: at load
		 * time charon still may chown, later not */
		if (g && (chown(this->state_dir, (uid_t)-1, g->gr_gid) < 0 || chmod(this->state_dir, 02750) < 0))
			DBG1(DBG_CFG, "ims-pcscf: group of %s: %s", this->state_dir, strerror(errno));
		clear_state_dir(this);
		charon->attributes->add_handler(charon->attributes, &this->handler);
		charon->bus->add_listener(charon->bus, &plugin->l->listener);
	}
	else
	{
		charon->bus->remove_listener(charon->bus, &plugin->l->listener);
		charon->attributes->remove_handler(charon->attributes, &this->handler);
	}
	return TRUE;
}

METHOD(plugin_t, get_name, char *,
	private_ims_pcscf_plugin_t *plugin)
{
	return "ims-pcscf";
}

METHOD(plugin_t, get_features, int,
	private_ims_pcscf_plugin_t *plugin, plugin_feature_t *features[])
{
	static plugin_feature_t f[] = {
		PLUGIN_CALLBACK((plugin_feature_callback_t)plugin_cb, NULL),
			PLUGIN_PROVIDE(CUSTOM, "ims-pcscf"),
	};
	*features = f;
	return countof(f);
}

CALLBACK(entry_destroy, void,
	sa_entry_t *e, const void *key)
{
	e->servers->destroy_offset(e->servers, offsetof(host_t, destroy));
	free(e->name);
	free(e);
}

METHOD(plugin_t, destroy, void,
	private_ims_pcscf_plugin_t *plugin)
{
	private_ims_pcscf_t *this = plugin->h;

	this->sas->destroy_function(this->sas, entry_destroy);
	this->lock->destroy(this->lock);
	free(this->prefix);
	free(this->state_dir);
	free(this);
	free(plugin->l);
	free(plugin);
}

PLUGIN_DEFINE(ims_pcscf)
{
	private_ims_pcscf_plugin_t *plugin;
	private_ims_pcscf_listener_t *listener;
	private_ims_pcscf_t *this;

	INIT(this,
		.handler = {
			.handle = _handle,
			.release = _release,
			.create_attribute_enumerator = _create_attribute_enumerator,
		},
		.prefix = strdup(lib->settings->get_str(lib->settings,
			"%s.plugins.ims-pcscf.connection_prefix", DEFAULT_PREFIX, lib->ns)),
		.state_dir = strdup(lib->settings->get_str(lib->settings,
			"%s.plugins.ims-pcscf.state_dir", DEFAULT_STATE_DIR, lib->ns)),
		.sas = hashtable_create(hashtable_hash_ptr, hashtable_equals_ptr, 8),
		.lock = mutex_create(MUTEX_TYPE_DEFAULT),
	);

	INIT(listener,
		.listener = {
			.ike_rekey = _ike_rekey,
		},
		.h = this,
	);

	INIT(plugin,
		.plugin = {
			.get_name = _get_name,
			.get_features = _get_features,
			.destroy = _destroy,
		},
		.h = this,
		.l = listener,
	);

	return &plugin->plugin;
}
