// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>
/* conf_load's SIM sections and conf_tunnel_effective's layers. */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "conf.h"

static int fails;

static void check(int ok, const char *what)
{
	printf("%s %s\n", ok ? "ok" : "FAIL", what);
	if (!ok)
		fails++;
}

static int load(const char *text, struct conf *c, char *err, size_t errlen)
{
	char path[] = "/tmp/conf_layers.XXXXXX";
	int fd = mkstemp(path), r;

	if (fd < 0 || write(fd, text, strlen(text)) != (ssize_t)strlen(text))
		return -2;
	close(fd);
	r = conf_load(path, c, err, errlen);
	unlink(path);
	return r;
}

int main(void)
{
	static struct conf c;
	struct tunnel_eff e;
	char err[256];

	check(load("[line0]\ncard = rsim:x\napn = ims-line\n"
	           "[vf]\ntype = sim\nimsi = 26202\nepdg = epdg.example.net\ndpd = 30\n"
	           "[one]\ntype = sim\niccid = 8949\napn = ims-card\n", &c, err, sizeof(err)) == 0, "loads");
	check(c.n_lines == 1 && c.n_sims == 2, "one line, two SIM sections");
	conf_tunnel_effective(&c, &c.lines[0], "", "", &e);
	check(!strcmp(e.apn, "ims-line") && !strcmp(e.origin[TK_APN], "[line0]"), "line layer without a card");
	check(!e.epdg[0] && e.dpd_s == 20, "defaults without a card");
	conf_tunnel_effective(&c, &c.lines[0], "262021234567890", "8944000000000000000", &e);
	check(!strcmp(e.epdg, "epdg.example.net") && strstr(e.origin[TK_EPDG], "[vf]"), "IMSI prefix matches");
	check(e.dpd_s == 30 && !strcmp(e.apn, "ims-line"), "SIM sets dpd, apn stays the line's");
	conf_tunnel_effective(&c, &c.lines[0], "262021234567890", "8949000000000000000", &e);
	check(!strcmp(e.apn, "ims-card") && strstr(e.origin[TK_APN], "[one]"), "ICCID prefix, later section wins");
	check(load("[line0]\ncard = rsim:x\n[s]\nepdg = x\ntype = sim\nimsi = 1\n", &c, err, sizeof(err)) < 0
	      && strstr(err, "first key"), "type = sim must come first");
	check(load("[line0]\ncard = rsim:x\n[s]\ntype = sim\napn = x\n", &c, err, sizeof(err)) < 0
	      && strstr(err, "imsi or iccid"), "a SIM section needs a match");
	check(load("[line0]\ncard = rsim:x\n[s]\ntype = sim\nimsi = 1\ncard = y\n", &c, err, sizeof(err)) < 0
	      && strstr(err, "per SIM"), "card cannot be set per SIM");
	return fails ? 1 : 0;
}
