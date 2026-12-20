/* SPDX-License-Identifier: GPL-2.0-only */
/* sms_pdu: known vectors and round trips (SUBMIT made into a DELIVER). */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sms_pdu.h"

static int fails;

#define CHECK(c, ...) do { \
		if (c) { \
			printf("ok   "); \
		} else { \
			printf("FAIL "); \
			fails++; \
		} \
		printf(__VA_ARGS__); \
		printf("\n"); \
	} while (0)

static int unhex(const char *h, unsigned char *out)
{
	int n = 0;

	for (; h[0] && h[1]; h += 2) {
		unsigned v;

		sscanf(h, "%2x", &v);
		out[n++] = v;
	}
	return n;
}

static void tohex(const unsigned char *b, int n, char *out)
{
	int i;

	for (i = 0; i < n; i++)
		sprintf(out + 2 * i, "%02X", b[i]);
	out[2 * n] = '\0';
}

/* an SMS-SUBMIT as the SMS-DELIVER the receiver would get: TP-MR and TP-VP
 * out, an SC time stamp in, the sender for the recipient */
static int submit_to_deliver(const struct sms_tpdu *s, unsigned char *d)
{
	const unsigned char *a = s->b;
	int p = 2, o = 0, dal = (a[2] + 1) / 2 + 2;
	static const unsigned char oa[] = { 0x0B, 0x91, 0x94, 0x71, 0x00, 0x00, 0x00, 0xF0 };
	static const unsigned char ts[] = { 0x62, 0x21, 0x02, 0x70, 0x00, 0x00, 0x40 };

	d[o++] = 0x04 | (a[0] & 0x40);
	memcpy(d + o, oa, sizeof(oa));
	o += sizeof(oa);
	p += dal;
	d[o++] = a[p++];                    /* PID */
	d[o++] = a[p++];                    /* DCS */
	p++;                                /* VP */
	memcpy(d + o, ts, sizeof(ts));
	o += sizeof(ts);
	memcpy(d + o, a + p, s->len - p);
	return o + s->len - p;
}

static void roundtrip(const char *name, const char *text, int want_parts)
{
	struct sms_tpdu t[SMS_MAX_PARTS];
	char got[8192] = "";
	int n = sms_encode_submit("+4917000000", text, 0x42, t, SMS_MAX_PARTS), i, ok = 1;

	CHECK(n == want_parts, "%s: %d part(s), want %d", name, n, want_parts);
	for (i = 0; i < n; i++) {
		unsigned char d[SMS_TPDU_MAX + 16];
		struct sms_deliver dv;
		int dl = submit_to_deliver(&t[i], d);

		if (t[i].len > 164 || sms_decode_deliver(d, dl, &dv)) {
			ok = 0;
			break;
		}
		if (n > 1 && (dv.ref != 0x42 || dv.total != n || dv.part != i + 1))
			ok = 0;
		if (n == 1 && dv.total)
			ok = 0;
		strcat(got, dv.text);
	}
	CHECK(ok && !strcmp(got, text), "%s: decodes back%s", name, ok ? "" : " (parts)");
}

int main(void)
{
	unsigned char b[512];
	char hex[1100];
	struct sms_deliver d;
	struct sms_tpdu t[SMS_MAX_PARTS];
	struct sms_rp rp;
	char num[48];
	int n;

	/* the textbook vectors (GSM 03.40 examples) */
	n = unhex("040BC87238880900F10000993092516195800AE8329BFD4697D9EC37", b);
	CHECK(!sms_decode_deliver(b, n, &d) && !strcmp(d.text, "hellohello")
		&& !strcmp(d.sender, "27838890001") && !strcmp(d.timestamp, "2099-03-29 15:16:59 +02:00"),
		"SMS-DELIVER textbook vector: '%s' from %s at %s", d.text, d.sender, d.timestamp);
	n = sms_encode_submit("+46708251358", "hellohello", 0, t, 1);
	tohex(t[0].b, n == 1 ? t[0].len : 0, hex);
	CHECK(n == 1 && !strcmp(hex, "11000B916407281553F80000AA0AE8329BFD4697D9EC37"),
		"SMS-SUBMIT textbook vector: %s", hex);

	roundtrip("GSM7 short", "Hallo Welt! @ $ _ {x} [y] ~ \\ | ^ \xE2\x82\xAC 100", 1);
	roundtrip("GSM7 160", "0123456789012345678901234567890123456789012345678901234567890123456789"
		"0123456789012345678901234567890123456789012345678901234567890123456789"
		"01234567890123456789", 1);
	{
		char s[400];
		int i;

		/* a € (escape + septet) right at the 153 boundary moves on */
		for (i = 0; i < 152; i++)
			s[i] = 'a' + i % 26;
		strcpy(s + 152, "\xE2\x82\xAC");
		strcat(s, "tail of the second part, more than 160 septets in all");
		roundtrip("GSM7 concatenated, escape at the boundary", s, 2);
	}
	{
		char s[600] = "";
		int i;

		for (i = 0; i < 160; i++)
			strcat(s, "\xC3\xA4");             /* ä: one septet, two UTF-8 bytes */
		roundtrip("GSM7 160 umlauts, one part", s, 1);
	}
	roundtrip("UCS2 short", "Gr\xC3\xBC\xC3\x9F" "e \xE2\x9C\x93 \xF0\x9F\x98\x80", 1);
	{
		char s[600] = "";
		int i;

		for (i = 0; i < 66; i++)
			strcat(s, "\xD0\x96");              /* Ж: UCS-2 */
		strcat(s, "\xF0\x9F\x98\x80");           /* a surrogate pair at unit 67 */
		strcat(s, " und weiter");
		roundtrip("UCS2 concatenated, surrogate pair at the boundary", s, 2);
	}
	CHECK(sms_encode_submit("nonumber", "x", 0, t, 1) == -1, "no number: refused");
	{
		static char big[20000];

		memset(big, 'x', 153 * SMS_MAX_PARTS + 1);
		CHECK(sms_encode_submit("+491", big, 0, t, SMS_MAX_PARTS) == -1, "more than %d parts: refused",
			SMS_MAX_PARTS);
	}

	/* the RP layer */
	n = sms_encode_submit("+4917000000", "hi", 0, t, 1);
	n = sms_rp_data_mo(7, "+491710760000", t[0].b, t[0].len, b, sizeof(b));
	CHECK(n > 0 && !sms_rp_parse(b, n, &rp) && rp.mti == RP_DATA_MS && rp.mr == 7 && rp.oa_len == 0
		&& rp.ud_len == t[0].len && !memcmp(rp.ud, t[0].b, t[0].len), "RP-DATA (MO) parses back");
	sms_rp_number(rp.da, rp.da_len, num, sizeof(num));
	CHECK(!strcmp(num, "+491710760000"), "its RP-DA: %s", num);
	n = sms_rp_ack_mo(9, b);
	tohex(b, n, hex);
	CHECK(!strcmp(hex, "020941020000"), "RP-ACK (MS): %s", hex);
	n = sms_rp_error_mo(9, RP_CAUSE_MEMORY_EXCEEDED, b);
	CHECK(!sms_rp_parse(b, n, &rp) && rp.mti == RP_ERROR_MS && rp.cause == 22 && rp.ud_len == 3,
		"RP-ERROR (MS) cause %d", rp.cause);
	n = unhex("0305", b);
	CHECK(!sms_rp_parse(b, n, &rp) && rp.mti == RP_ACK_N && rp.mr == 5 && !rp.ud, "RP-ACK (network)");
	n = unhex("05050129", b);
	CHECK(!sms_rp_parse(b, n, &rp) && rp.mti == RP_ERROR_N && rp.cause == 41, "RP-ERROR (network) cause 41");
	n = unhex("0105", b);
	CHECK(sms_rp_parse(b, n, &rp) == -1, "RP-DATA too short: refused");
	n = unhex("01050791947101000000F0000B04", b);
	CHECK(sms_rp_parse(b, n, &rp) == -1, "RP-DATA whose RP-UD runs past its end: refused");

	printf(fails ? "%d FAILED\n" : "all passed\n", fails);
	return fails ? 1 : 0;
}
