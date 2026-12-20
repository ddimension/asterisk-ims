/* SPDX-License-Identifier: GPL-2.0-only */
/* SMS over IP: the PDUs (sms_pdu.h). */

#include <stdio.h>
#include <string.h>

#include "sms_pdu.h"

/* GSM 03.38 default alphabet: septet -> code point */
static const unsigned short GSM7[128] = {
	0x40, 0xA3, 0x24, 0xA5, 0xE8, 0xE9, 0xF9, 0xEC, 0xF2, 0xC7, 0x0A, 0xD8, 0xF8, 0x0D, 0xC5, 0xE5,
	0x0394, 0x5F, 0x03A6, 0x0393, 0x039B, 0x03A9, 0x03A0, 0x03A8, 0x03A3, 0x0398, 0x039E, 0x1B, 0xC6, 0xE6, 0xDF, 0xC9,
	0x20, 0x21, 0x22, 0x23, 0xA4, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
	0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
	0xA1, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
	0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0xC4, 0xD6, 0xD1, 0xDC, 0xA7,
	0xBF, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F,
	0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0xE4, 0xF6, 0xF1, 0xFC, 0xE0,
};

/* the extension table (after a 0x1B escape) */
static const struct { unsigned char s; unsigned short cp; } GSM7_EXT[] = {
	{ 10, 0x0C }, { 20, 0x5E }, { 40, 0x7B }, { 41, 0x7D }, { 47, 0x5C },
	{ 60, 0x5B }, { 61, 0x7E }, { 62, 0x5D }, { 64, 0x7C }, { 101, 0x20AC },
};

#define MAX_UNITS (SMS_MAX_PARTS * 160)

/* UTF-8 -> code points; invalid bytes become U+FFFD */
static int utf8_decode(const char *s, unsigned *cps, int max)
{
	const unsigned char *p = (const unsigned char *)s;
	int n = 0;

	while (*p && n < max) {
		unsigned c = *p, cp;
		int k;

		if (c < 0x80) {
			cp = c;
			k = 0;
		} else if ((c & 0xE0) == 0xC0) {
			cp = c & 0x1F;
			k = 1;
		} else if ((c & 0xF0) == 0xE0) {
			cp = c & 0x0F;
			k = 2;
		} else if ((c & 0xF8) == 0xF0) {
			cp = c & 0x07;
			k = 3;
		} else {
			cps[n++] = 0xFFFD;
			p++;
			continue;
		}
		p++;
		while (k > 0 && (*p & 0xC0) == 0x80) {
			cp = (cp << 6) | (*p++ & 0x3F);
			k--;
		}
		cps[n++] = k ? 0xFFFD : cp;
	}
	return *p ? -1 : n;
}

static int utf8_put(char *out, size_t len, size_t *o, unsigned cp)
{
	unsigned char b[4];
	int n, i;

	if (cp < 0x80) {
		b[0] = cp;
		n = 1;
	} else if (cp < 0x800) {
		b[0] = 0xC0 | (cp >> 6);
		b[1] = 0x80 | (cp & 0x3F);
		n = 2;
	} else if (cp < 0x10000) {
		b[0] = 0xE0 | (cp >> 12);
		b[1] = 0x80 | ((cp >> 6) & 0x3F);
		b[2] = 0x80 | (cp & 0x3F);
		n = 3;
	} else {
		b[0] = 0xF0 | (cp >> 18);
		b[1] = 0x80 | ((cp >> 12) & 0x3F);
		b[2] = 0x80 | ((cp >> 6) & 0x3F);
		b[3] = 0x80 | (cp & 0x3F);
		n = 4;
	}
	if (*o + n >= len)
		return -1;
	for (i = 0; i < n; i++)
		out[(*o)++] = b[i];
	out[*o] = '\0';
	return 0;
}

/* a code point as septets (1 or 2), 0 when not in the alphabet */
static int to_septet(unsigned cp, unsigned char *s)
{
	size_t i;

	if (cp == 0x1B)
		return 0;
	for (i = 0; i < 128; i++)
		if (GSM7[i] == cp) {
			s[0] = i;
			return 1;
		}
	for (i = 0; i < sizeof(GSM7_EXT) / sizeof(GSM7_EXT[0]); i++)
		if (GSM7_EXT[i].cp == cp) {
			s[0] = 0x1B;
			s[1] = GSM7_EXT[i].s;
			return 2;
		}
	return 0;
}

/* septets packed LSB first after fill bits; octets written */
static int pack7(const unsigned char *sep, int n, int fill, unsigned char *out)
{
	unsigned carry = 0;
	int bits = fill, o = 0, i;

	for (i = 0; i < n; i++) {
		carry |= (unsigned)sep[i] << bits;
		bits += 7;
		while (bits >= 8) {
			out[o++] = carry & 0xFF;
			carry >>= 8;
			bits -= 8;
		}
	}
	if (bits > 0)
		out[o++] = carry & 0xFF;
	return o;
}

/* a TP address: [digits, type, BCD...]; -1 for no number */
static int tp_address(const char *number, unsigned char *out)
{
	const char *d = number;
	int n = 0, o = 2, intl = *d == '+';

	if (intl)
		d++;
	if (!*d || strspn(d, "0123456789") != strlen(d) || strlen(d) > 20)
		return -1;
	out[1] = intl ? 0x91 : 0x81;
	out[0] = strlen(d);
	for (; n < out[0]; n += 2)
		out[o++] = (d[n] - '0') | ((n + 1 < out[0] ? d[n + 1] - '0' : 0x0F) << 4);
	return o;
}

int sms_encode_submit(const char *number, const char *text, int ref,
	struct sms_tpdu *out, int max)
{
	static __thread unsigned cps[MAX_UNITS], units[MAX_UNITS];
	static __thread unsigned char sep[MAX_UNITS * 2];
	unsigned char da[16];
	int dal = tp_address(number ? number : "", da);
	int n = text ? utf8_decode(text, cps, MAX_UNITS) : 0;
	int gsm7 = 1, ns = 0, nu = 0, i, parts, pos, total;
	int starts[SMS_MAX_PARTS + 1];

	if (dal < 0 || n < 0 || max < 1)
		return -1;
	for (i = 0; i < n && gsm7; i++) {
		int k = ns + 2 <= (int)sizeof(sep) ? to_septet(cps[i], sep + ns) : 0;

		if (!k)
			gsm7 = 0;
		ns += k;
	}
	if (!gsm7)
		for (i = 0; i < n; i++) {
			if (nu + 2 > MAX_UNITS)
				return -1;
			if (cps[i] > 0xFFFF) {
				unsigned v = cps[i] - 0x10000;

				units[nu++] = 0xD800 | (v >> 10);
				units[nu++] = 0xDC00 | (v & 0x3FF);
			} else {
				units[nu++] = cps[i];
			}
		}
	total = gsm7 ? ns : nu;
	/* the parts: no escape pair, no surrogate pair across a boundary */
	parts = 0;
	starts[0] = 0;
	if (total <= (gsm7 ? 160 : 70)) {
		parts = 1;
		starts[1] = total;
	} else {
		for (pos = 0; pos < total; parts++) {
			int m = total - pos < (gsm7 ? 153 : 67) ? total - pos : (gsm7 ? 153 : 67);

			if (parts >= max || parts >= SMS_MAX_PARTS)
				return -1;
			if (m == (gsm7 ? 153 : 67) && pos + m < total) {
				if (gsm7 ? sep[pos + m - 1] == 0x1B : (units[pos + m - 1] >= 0xD800 && units[pos + m - 1] <= 0xDBFF))
					m--;
			}
			pos += m;
			starts[parts + 1] = pos;
		}
	}
	if (parts > max)
		return -1;
	for (i = 0; i < parts; i++) {
		struct sms_tpdu *t = &out[i];
		int concat = parts > 1, o = 0, k;
		int a = starts[i], b = starts[i + 1];

		t->b[o++] = 0x11 | (concat ? 0x40 : 0);   /* SMS-SUBMIT, VP relative, UDHI */
		t->b[o++] = 0x00;                         /* TP-MR: the SC's own */
		memcpy(t->b + o, da, dal);
		o += dal;
		t->b[o++] = 0x00;                         /* TP-PID */
		t->b[o++] = gsm7 ? 0x00 : 0x08;           /* TP-DCS */
		t->b[o++] = 0xAA;                         /* TP-VP: 4 days */
		if (gsm7) {
			unsigned char udh[6] = { 0x05, 0x00, 0x03, ref & 0xFF, parts, i + 1 };

			/* TP-UDL in septets, the header's 6 octets as 7 septets */
			t->b[o++] = (b - a) + (concat ? 7 : 0);
			if (concat) {
				memcpy(t->b + o, udh, 6);
				o += 6;
			}
			o += pack7(sep + a, b - a, concat ? 1 : 0, t->b + o);
		} else {
			t->b[o++] = (concat ? 6 : 0) + 2 * (b - a);
			if (concat) {
				t->b[o++] = 0x05;
				t->b[o++] = 0x00;
				t->b[o++] = 0x03;
				t->b[o++] = ref & 0xFF;
				t->b[o++] = parts;
				t->b[o++] = i + 1;
			}
			for (k = a; k < b; k++) {
				t->b[o++] = units[k] >> 8;
				t->b[o++] = units[k] & 0xFF;
			}
		}
		t->len = o;
	}
	return parts;
}

static unsigned char at(const unsigned char *a, int len, int i)
{
	return i >= 0 && i < len ? a[i] : 0;
}

/* n septets from off, the first skip of them (the header) dropped, as text */
static void gsm7_text(const unsigned char *a, int len, int off, int n, int skip,
	char *out, size_t olen)
{
	unsigned carry = 0;
	int bits = 0, oi = off, i, esc = 0;
	size_t o = 0;

	out[0] = '\0';
	for (i = 0; i < n; i++) {
		unsigned s;

		while (bits < 7) {
			carry |= (unsigned)at(a, len, oi++) << bits;
			bits += 8;
		}
		s = carry & 0x7F;
		carry >>= 7;
		bits -= 7;
		if (i < skip)
			continue;
		if (esc) {
			unsigned cp = 0x20;
			size_t k;

			for (k = 0; k < sizeof(GSM7_EXT) / sizeof(GSM7_EXT[0]); k++)
				if (GSM7_EXT[k].s == s)
					cp = GSM7_EXT[k].cp;
			esc = 0;
			if (utf8_put(out, olen, &o, cp))
				return;
		} else if (s == 0x1B) {
			esc = 1;
		} else if (utf8_put(out, olen, &o, GSM7[s])) {
			return;
		}
	}
	if (esc)
		utf8_put(out, olen, &o, 0x20);
}

static void ucs2_text(const unsigned char *a, int off, int n, char *out, size_t olen)
{
	size_t o = 0;
	int i;

	out[0] = '\0';
	for (i = 0; i + 1 < n; i += 2) {
		unsigned cp = (a[off + i] << 8) | a[off + i + 1];

		if (cp >= 0xD800 && cp <= 0xDBFF && i + 3 < n) {
			unsigned lo = (a[off + i + 2] << 8) | a[off + i + 3];

			if (lo >= 0xDC00 && lo <= 0xDFFF) {
				cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
				i += 2;
			}
		}
		if (utf8_put(out, olen, &o, cp))
			return;
	}
}

static void bcd_digits(const unsigned char *a, int n, char *out, size_t olen, size_t o)
{
	int i;

	for (i = 0; i < n && o + 2 < olen; i++) {
		out[o++] = '0' + (a[i] & 0x0F) % 10;
		if ((a[i] >> 4) != 0x0F && o + 1 < olen)
			out[o++] = '0' + (a[i] >> 4) % 10;
	}
	out[o] = '\0';
}

int sms_decode_deliver(const unsigned char *a, int len, struct sms_deliver *d)
{
	int pos = 0, nd, ton, octs, dcs, udl, udhi, enc, ud;
	int skip_sept = 0, skip_oct = 0, need;

	memset(d, 0, sizeof(*d));
	if (len < 2 || (a[0] & 0x03) != 0x00)     /* TP-MTI 00: SMS-DELIVER */
		return -1;
	udhi = a[0] & 0x40;
	pos = 1;
	nd = at(a, len, pos++);
	ton = (at(a, len, pos++) >> 4) & 0x07;
	octs = (nd + 1) / 2;
	if (pos + octs + 10 > len)
		return -1;
	if (ton == 5) {
		gsm7_text(a, len, pos, nd * 4 / 7, 0, d->sender, sizeof(d->sender));
	} else {
		if (ton == 1)
			d->sender[0] = '+';
		bcd_digits(a + pos, octs, d->sender, sizeof(d->sender), ton == 1);
	}
	pos += octs;
	pos++;                                    /* TP-PID */
	dcs = a[pos++];
	{
		const unsigned char *t = a + pos;
		int tz = ((t[6] & 0x07) * 10 + (t[6] >> 4)) * 15;
#define SD(i) (((t[i] & 0x0F) % 10) * 10 + ((t[i] >> 4) % 10))
		snprintf(d->timestamp, sizeof(d->timestamp), "20%02d-%02d-%02d %02d:%02d:%02d %c%02d:%02d",
			SD(0), SD(1), SD(2), SD(3), SD(4), SD(5), (t[6] & 0x08) ? '-' : '+', tz / 60, tz % 60);
#undef SD
	}
	pos += 7;
	udl = a[pos++];
	/* the alphabet (TS 23.038 4) */
	if ((dcs >> 4) <= 0x07)
		enc = (dcs & 0x0C) >> 2;              /* 0 GSM7, 1 8-bit, 2 UCS-2 */
	else if ((dcs >> 4) == 0x0E)
		enc = 2;
	else if ((dcs >> 4) == 0x0F)
		enc = (dcs & 0x04) ? 1 : 0;
	else
		enc = 0;
	if (enc == 3)
		enc = 1;
	ud = pos;
	need = enc == 0 ? (udl * 7 + 7) / 8 : udl;
	if (ud + need > len)
		return -1;
	if (udhi) {
		int udhl = at(a, len, ud), p = ud + 1, end = ud + 1 + udhl;

		if (udhl + 1 > need)
			return -1;
		while (p + 1 < end) {
			int iei = a[p], il = a[p + 1];

			p += 2;
			if (iei == 0x00 && il == 3 && p + 3 <= end) {
				d->ref = a[p];
				d->total = a[p + 1];
				d->part = a[p + 2];
			} else if (iei == 0x08 && il == 4 && p + 4 <= end) {
				d->ref = (a[p] << 8) | a[p + 1];
				d->total = a[p + 2];
				d->part = a[p + 3];
			}
			p += il;
		}
		skip_oct = udhl + 1;
		skip_sept = ((udhl + 1) * 8 + 6) / 7;
	}
	if (d->total < 2 || d->part < 1 || d->part > d->total)
		d->total = d->part = d->ref = 0;
	if (enc == 0) {
		gsm7_text(a, len, ud, udl, skip_sept, d->text, sizeof(d->text));
	} else if (enc == 2) {
		ucs2_text(a, ud + skip_oct, udl - skip_oct, d->text, sizeof(d->text));
	} else {
		int i;
		size_t o = 0;

		for (i = ud + skip_oct; i < ud + udl && o + 3 < sizeof(d->text); i++)
			o += snprintf(d->text + o, sizeof(d->text) - o, "%02X", a[i]);
	}
	return 0;
}

/* an RP address value: type + BCD, F-padded; its length, -1 */
static int rp_address(const char *number, unsigned char *out)
{
	const char *d = number;
	int n, o = 1, intl = *d == '+';

	if (intl)
		d++;
	if (!*d || strspn(d, "0123456789") != strlen(d) || strlen(d) > 20)
		return -1;
	int dl = strlen(d);

	out[0] = intl ? 0x91 : 0x81;
	for (n = 0; n < dl; n += 2)
		out[o++] = (d[n] - '0') | ((n + 1 < dl ? d[n + 1] - '0' : 0x0F) << 4);
	return o;
}

int sms_rp_data_mo(int mr, const char *smsc, const unsigned char *tpdu, int tlen,
	unsigned char *out, int max)
{
	unsigned char da[12];
	int dl = rp_address(smsc ? smsc : "", da), o = 0;

	if (dl < 0 || tlen < 1 || tlen > 255 || 5 + dl + tlen > max)
		return -1;
	out[o++] = RP_DATA_MS;
	out[o++] = mr & 0xFF;
	out[o++] = 0x00;                          /* RP-OA: none from the MS */
	out[o++] = dl;
	memcpy(out + o, da, dl);
	o += dl;
	out[o++] = tlen;
	memcpy(out + o, tpdu, tlen);
	return o + tlen;
}

int sms_rp_ack_mo(int mr, unsigned char *out)
{
	static const unsigned char tail[] = { 0x41, 0x02, 0x00, 0x00 };

	out[0] = RP_ACK_MS;
	out[1] = mr & 0xFF;
	memcpy(out + 2, tail, sizeof(tail));
	return 6;
}

int sms_rp_error_mo(int mr, int cause, unsigned char *out)
{
	out[0] = RP_ERROR_MS;
	out[1] = mr & 0xFF;
	out[2] = 0x01;
	out[3] = cause & 0x7F;
	out[4] = 0x41;                            /* RP-User-Data */
	out[5] = 0x03;
	out[6] = 0x00;                            /* SMS-DELIVER-REPORT */
	out[7] = cause == RP_CAUSE_MEMORY_EXCEEDED ? 0xD3 : 0xFF;   /* TP-FCS */
	out[8] = 0x00;
	return 9;
}

int sms_rp_parse(const unsigned char *a, int len, struct sms_rp *rp)
{
	int p = 2;

	memset(rp, 0, sizeof(*rp));
	rp->cause = -1;
	if (len < 2)
		return -1;
	rp->mti = a[0] & 0x07;
	rp->mr = a[1];
#define TAKE(ptr, n) do { \
		if (p >= len || p + 1 + a[p] > len) \
			return -1; \
		(n) = a[p]; \
		(ptr) = a + p + 1; \
		p += 1 + a[p]; \
	} while (0)
	if (rp->mti == RP_DATA_N || rp->mti == RP_DATA_MS) {
		TAKE(rp->oa, rp->oa_len);
		TAKE(rp->da, rp->da_len);
		TAKE(rp->ud, rp->ud_len);
		return 0;
	}
	if (rp->mti == RP_ERROR_N || rp->mti == RP_ERROR_MS) {
		const unsigned char *c;
		int cl;

		TAKE(c, cl);
		if (cl < 1)
			return -1;
		rp->cause = c[0] & 0x7F;
	}
	if (p < len && a[p] == 0x41) {
		p++;
		TAKE(rp->ud, rp->ud_len);
	}
#undef TAKE
	return 0;
}

void sms_rp_number(const unsigned char *v, int len, char *out, size_t olen)
{
	size_t o = 0;

	if (!olen)
		return;
	out[0] = '\0';
	if (len < 2)
		return;
	if (((v[0] >> 4) & 0x07) == 1 && olen > 1)
		out[o++] = '+';
	bcd_digits(v + 1, len - 1, out, olen, o);
}
