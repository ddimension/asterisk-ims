/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * SMS over IP (3GPP TS 24.341): the PDUs, without I/O. The RP layer of
 * TS 24.011 7.3 carried in a SIP MESSAGE (application/vnd.3gpp.sms), and
 * the TPDUs of TS 23.040 inside it: SMS-SUBMIT out (GSM 7-bit default
 * alphabet or UCS-2, concatenated past one part), SMS-DELIVER in. After
 * wwand's src-ucode/sms_pdu.uc and wwand-ims' ue/smsip.uc.
 */
#ifndef IMS_SMS_PDU_H
#define IMS_SMS_PDU_H

#include <stddef.h>

#define SMS_MAX_PARTS 16
#define SMS_TPDU_MAX 176
#define SMS_PART_TEXT (160 * 3 + 1)   /* one part's text, UTF-8, with NUL: 160 septets of up to 3 bytes */

/* RP message types (TS 24.011 8.2.2) */
enum {
	RP_DATA_MS = 0, RP_DATA_N = 1, RP_ACK_MS = 2, RP_ACK_N = 3,
	RP_ERROR_MS = 4, RP_ERROR_N = 5, RP_SMMA_MS = 6,
};
#define RP_CAUSE_MEMORY_EXCEEDED 22
#define RP_CAUSE_PROTOCOL_ERROR 111

struct sms_tpdu {
	unsigned char b[SMS_TPDU_MAX];
	int len;
};

/*
 * SMS-SUBMIT TPDUs for text (UTF-8) to number ('+' international, else
 * digits): GSM 7-bit when every character is in the default alphabet or
 * its extension, else UCS-2; one part up to 160 septets / 70 units, else
 * parts of 153 / 67 with a concatenation header of reference ref. Returns
 * the number of parts, -1 for a number that is no number or a text that
 * needs more than max parts.
 */
int sms_encode_submit(const char *number, const char *text, int ref,
	struct sms_tpdu *out, int max);

struct sms_deliver {
	char sender[48];                /* '+49...', or an alphanumeric name */
	char timestamp[32];             /* "2026-12-20 07:00:00 +01:00" */
	int ref, total, part;           /* concatenation; total 0: a single part */
	char text[SMS_PART_TEXT];       /* UTF-8 (8-bit data: as hex) */
};

/* an SMS-DELIVER TPDU (no SMSC octets in front); 0, or -1 when it is none
 * or malformed */
int sms_decode_deliver(const unsigned char *tpdu, int len, struct sms_deliver *d);

/* RP-DATA MS->network: MR, no RP-OA, RP-DA = the SC, RP-UD = the TPDU;
 * its length, or -1 */
int sms_rp_data_mo(int mr, const char *smsc, const unsigned char *tpdu, int tlen,
	unsigned char *out, int max);
/* RP-ACK MS->network for an SMS-DELIVER, with an empty SMS-DELIVER-REPORT
 * (out: 6 octets) */
int sms_rp_ack_mo(int mr, unsigned char *out);
/* RP-ERROR MS->network with the cause and an SMS-DELIVER-REPORT for it
 * (out: 9 octets) */
int sms_rp_error_mo(int mr, int cause, unsigned char *out);

struct sms_rp {
	int mti, mr, cause;             /* cause: RP-ERROR only, else -1 */
	const unsigned char *oa, *da, *ud;
	int oa_len, da_len, ud_len;
};

/* an RP message; 0, or -1 when it is too short for what its type says */
int sms_rp_parse(const unsigned char *b, int len, struct sms_rp *rp);

/* an RP address value (type of number + BCD) as '+49...' */
void sms_rp_number(const unsigned char *v, int len, char *out, size_t olen);

#endif
