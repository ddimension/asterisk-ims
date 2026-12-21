# asterisk/asterisk PR 2426: RTP socket callback

https://github.com/asterisk/asterisk/pull/2426, from branch `rtp-socket-cb`
of ddimension/asterisk, against master (476ebeb, 2026-12-21). Patch:
`0001-…patch`; the clone is /vol/release/asterisk-ims/asterisk-upstream.

It adds `socket_cb`/`socket_data` to `ast_rtp_instance_options` (used by
res_rtp_asterisk for RTP and RTCP) and the session supplement callback
`rtp_instance_options` (res_pjsip_sdp_rtp). With it res_pjsip_ims can
hand ims-netd's netns sockets to Asterisk at creation instead of the
`dup2()` swap (`swap_rtp`) and its CI guard.

Status 2026-12-21: closed unmerged 11 minutes after submission by jcolp:
"After reading the description of this I'm going to make the decision to
not accept this change at this point and close the PR. If other
developers see value in this then it can be revisited." Labels:
ai-generated. The CLA was not signed yet. Reviewed before with Claude Fable 5.2 and Codex;
built in dev mode, /res/res_rtp/ passes, a PJSIP call to itself works.

Until Asterisk ships it, res_pjsip_ims keeps the swap.
