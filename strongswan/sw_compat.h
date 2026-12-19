/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Lets wwand-ims' charon plugins (written for strongSwan 6.0.7, OpenWrt's)
 * build against Debian trixie's strongSwan 6.0.1, which has no PLUGIN_DEFINE
 * yet: there the plugin loader looks for <name>_plugin_create() (plugin.h,
 * "The plugin function is named plugin_name_plugin_create()").
 *
 * Force-included before every plugin source (-include), after strongSwan's
 * config.h is on the include path.
 */
#ifndef IMS_SW_COMPAT_H
#define IMS_SW_COMPAT_H

#include "config.h"
#include <plugins/plugin.h>

#ifndef PLUGIN_DEFINE
#define PLUGIN_DEFINE(p) plugin_t *p##_plugin_create()
#endif

#endif
