/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 André Valentin <avalentin@marcant.net> */
/* ims-netd's log: stderr (journald). Never key material, never an IMSI. */
#ifndef IMS_LOG_H
#define IMS_LOG_H

void logmsg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif
