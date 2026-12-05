// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>
// sipd core: a registrar and back-to-back user agent between SIP phones on
// the LAN and the modem's IMS calls (the ims plugin's ops and events).
//
// Everything outside is injected (env), so the logic runs in host tests:
//   env.send(text, addr)             addr = { address, port }
//   env.ims(op, args, cb)            the ims plugin op on env.cfg.modem
//   env.media.start(call) -> port    a local RTP port for the call
//   env.media.connect(call)          call.remote_rtp and call.codec are set
//   env.media.stop(call)
//   env.timer(ms, fn) -> { cancel }
//   env.now() -> seconds, env.random() -> hex string, env.log(level, msg)
//   env.cfg = { ip, port, realm, modem, codecs, users: { name: { password } } }
//   env.bindings_changed(bindings)   optional: persist them (sipd.uc, /var/run)
//
// Calls: over the router's own UE (env.line) up to MAX_LINE_CALLS at once,
// so a second call can wait or be placed while the first is held; over the
// QMI backend one, the modem's one voice line. Beyond that 486 Busy Here.
//
// The other backend, the router's own IMS UE (sipd/line_ue.uc), comes as
//   env.line   { ready(), ue_addr(), dial(number, ev, { offer, ims_port }) -> call }
//              plus core.on_line_incoming(inc) for the calls it receives
//   env.relay  { alloc() -> media, connect(media, far), update(media, far), stop(media) } (sipd/relay.uc)
//   env.sdp    { relay: ue/call.uc sdp_relay, media: sdp_media, dir: sdp_dir, tel: tel_uri,
//                has_video: sdp_has_video }
//              (an ES module, so the entry imports it and hands it in)
// With it the SDP is relayed: the AMR-WB/AMR and telephone-event lines go
// from one leg to the other with their payload types, only address and
// port change (ue/call.uc sdp_relay), and the RTP is moved 1:1. So is an
// offer inside a running call, either way (see "offers inside a call").

'use strict';

let S = require('sipd_sip');

const T1 = 500, T2 = 4000, TIMER_B = 64 * T1;	// RFC 3261 17.1.1.1/17.1.2.2
const NONCE_TTL = 300;
const NONCE_MAX = 256;
const HISTORY = 10;

function create(env)
{
	let cfg = env.cfg;
	let log = env.log;
	let U = { sdp_relay: env.sdp?.relay, sdp_media: env.sdp?.media, sdp_dir: env.sdp?.dir ?? (() => 'sendrecv'),
	          tel: env.sdp?.tel ?? (() => null), has_video: env.sdp?.has_video ?? (() => false) };
	let bindings = {};		// user -> { contact, addr, expires }
	let nonces = {};		// nonce -> { at, nc } (new_nonce)
	// the calls, by the Call-ID of their leg to the phone. Two over the UE
	// line: one up and one held or waiting is what call waiting and a
	// consultation call before a transfer need; a third would need a
	// conference bridge, and sipd mixes no media.
	const MAX_LINE_CALLS = 2;
	let calls = {};
	let history = [];		// the last HISTORY calls, newest first

	let live = (c) => c != null && calls[c.call_id] === c;
	let room = () => length(keys(calls)) < (env.line ? MAX_LINE_CALLS : 1);
	let oldest = () => {
		let o = null;
		for (let id, c in calls)
			if (!o || (c.started ?? 0) < (o.started ?? 0))
				o = c;
		return o;
	};

	let me = () => sprintf('%s:%d', cfg.ip, cfg.port);
	let tag = () => substr(env.random(), 0, 10);
	let branch = () => 'z9hG4bK' + substr(env.random(), 0, 16);

	let send = (text, addr) => env.send(text, addr);

	// where a request came from: rport/received (RFC 3581) means the source
	// address, which is also right without NAT on a LAN
	// ... and the transport it came over: a TCP request is answered on its
	// connection, and a phone registered over TCP gets its INVITE there
	let source = (from) => ({ address: from.address, port: from.port,
	                          transport: from.transport ?? 'UDP', conn: from.conn });
	let tp = (addr) => addr?.transport ?? 'UDP';

	// A request inside a call is taken only from the phone the call is with:
	// its address, and over TCP its connection. In-dialog requests carry no
	// digest (RFC 3261 22.1), so the Call-ID was all a BYE, CANCEL, INFO,
	// UPDATE or re-INVITE needed, from any host on the LAN — enough to end a
	// call, or move its media somewhere else. The address is no proof (UDP
	// sources can be forged on a LAN), but it keeps out every host that does
	// not bother; REFER has checked it from the start.
	let from_phone = (c, from) => c?.addr != null && from?.address == c.addr.address &&
		(tp(c.addr) != 'TCP' || from?.conn == c.addr.conn);
	let not_phone = (req, from) => send(S.response(req, 403, 'Forbidden', { headers: [
		[ 'Warning', '399 wwand-ims "not from the phone this call is with"' ] ] }), source(from));

	// ---- authentication -----------------------------------------------------

	// nonce -> { at, nc }: when it was issued and the highest nonce count a
	// request under it has used. At most NONCE_MAX: every request that fails
	// authentication gets a fresh one, so without a bound any host on the
	// LAN could grow the table (and the purge walk over it) at will; the
	// oldest goes first, and a phone whose nonce went that way is simply
	// challenged again with stale=true.
	let new_nonce = () => {
		let n = env.random();
		let t = env.now();
		let oldest = null, count = 0;

		for (let k, e in nonces) {
			if (t - e.at > NONCE_TTL) {
				delete nonces[k];
				continue;
			}
			count++;
			if (oldest == null || e.at < nonces[oldest].at)
				oldest = k;
		}
		if (count >= NONCE_MAX && oldest != null)
			delete nonces[oldest];
		nonces[n] = { at: t, nc: 0 };
		return n;
	};

	// The digest-uri has to be the request's own URI (RFC 2617 3.2.2.5):
	// the digest covers a.uri, and what sipd acts on is req.uri, so without
	// this a captured header was good for any target — the number dialled
	// comes from the Request-URI. Compared as sent, case aside: a phone
	// copies its Request-URI into the header.
	let same_uri = (a, b) => a != null && b != null && lc(a) == lc(b);

	// The authenticated user, or null after sending the challenge.
	// Replay protection is the nonce count (RFC 2617 3.2.2, qop=auth): a
	// request under a nonce must count higher than every one before it, so
	// a captured header cannot be sent again. Hence qop=auth is required —
	// the RFC 2069 form without it has no count, and a header of that form
	// stayed valid for the nonce's whole lifetime. A correct digest under a
	// nonce sipd no longer holds (expired, dropped, a restart) is answered
	// with stale=true: the phone then retries with the new nonce without
	// asking its user for the password again (RFC 2617 3.2.1).
	let authenticate = (req, from, header, status, reason, challenge_header) => {
		let a = S.auth_parse(S.get(req, header));
		let user = a ? cfg.users[a.username] : null;
		let stale = false;

		if (a && user && a.realm == cfg.realm && lc(a.qop ?? '') == 'auth' &&
		    match(a.nc ?? '', /^[0-9a-fA-F]{8}$/) && same_uri(a.uri, req.uri) &&
		    S.auth_check(a, req.method, user.password)) {
			let n = nonces[a.nonce];
			let nc = hex(a.nc);

			if (n != null && env.now() - n.at <= NONCE_TTL && nc > n.nc) {
				n.nc = nc;
				return a.username;
			}
			if (n == null || env.now() - n.at > NONCE_TTL)
				stale = true;
			else
				log('warn', sprintf('sipd: %s from %s:%d repeats nonce count %s — refused as a replay',
					a.username, from.address, from.port, a.nc));
		}

		send(S.response(req, status, reason, { to_tag: tag(), headers: [
			[ challenge_header, S.challenge(cfg.realm, new_nonce(), stale) ] ] }), source(from));
		return null;
	};

	// ---- registrar ----------------------------------------------------------

	let on_register = (req, from) => {
		let user = authenticate(req, from, 'authorization', 401, 'Unauthorized', 'WWW-Authenticate');

		if (!user)
			return;

		let contact = S.get(req, 'contact');
		let exp = +(S.param(contact, 'expires') ?? S.get(req, 'expires') ?? 3600);

		if (contact == '*' || exp == 0) {
			delete bindings[user];
			env.bindings_changed?.(bindings);
			log('info', sprintf('sipd: %s unregistered', user));
			return send(S.response(req, 200, 'OK', { to_tag: tag() }), source(from));
		}

		exp = min(max(exp, 60), 3600);

		// A RENEWAL IS NOT NEWS. A phone refreshes its binding long before it
		// runs out — an Obihai ATA every 30 s — and an info line per refresh
		// buried everything else in logread (ddimension/wwand-ims#1). Said
		// once when a binding appears, moves (another contact or source) or
		// comes back after it had expired; a refresh of a live one is debug.
		let old = bindings[user];
		let addr = source(from);
		let fresh = !old || old.expires <= env.now() || old.contact != S.uri_of(contact) ||
			old.addr?.address != addr?.address || old.addr?.port != addr?.port;

		bindings[user] = { contact: S.uri_of(contact), addr: addr, expires: env.now() + exp };
		env.bindings_changed?.(bindings);
		log(fresh ? 'info' : 'debug', sprintf('sipd: %s registered at %s:%d', user, from.address, from.port));
		send(S.response(req, 200, 'OK', { to_tag: tag(), headers: [
			[ 'Contact', sprintf('<%s>;expires=%d', S.uri_of(contact), exp) ] ] }), source(from));
	};

	let registered = () => {
		let t = env.now();

		for (let u, b in bindings)
			if (b.expires > t)
				return u;
		return null;
	};

	// ---- dialog helpers -------------------------------------------------------

	let our_contact = (addr) => (tp(addr) == 'TCP')
		? sprintf('<sip:wwand@%s;transport=tcp>', me()) : sprintf('<sip:wwand@%s>', me());

	let stop_retx = (c) => {
		c.retx?.cancel();
		c.retx = null;
	};

	// resend `text` with RFC 3261 doubling (T1, capped at T2) until stopped or
	// TIMER_B ran out; then give_up(). Over TCP only the timeout: a reliable
	// transport is not retransmitted on (RFC 3261 17.1.1.2).
	let retransmit = (c, text, addr, give_up) => {
		stop_retx(c);
		if (tp(addr) == 'TCP') {
			send(text, addr);
			c.retx = env.timer(TIMER_B, () => { c.retx = null; give_up?.(); });
			return;
		}
		let wait = T1, spent = 0;
		let tick;

		tick = () => {
			spent += wait;
			if (spent >= TIMER_B) {
				c.retx = null;
				return give_up?.();
			}
			send(text, addr);
			wait = min(wait * 2, T2);
			c.retx = env.timer(wait, tick);
		};
		send(text, addr);
		c.retx = env.timer(wait, tick);
	};

	// incoming calls that are over: the phone's final answer to our INVITE
	// may still come or come again — a 487 after our CANCEL, or a 200 whose
	// ACK got lost — and each needs its ACK, or the phone repeats it for 32 s
	// (RFC 3261 13.3.1.4, 17.2.1)
	let ended_in = {};

	// one call into the history (env.history_changed persists it)
	let record = (r) => {
		unshift(history, r);
		if (length(history) > HISTORY)
			history = slice(history, 0, HISTORY);
		env.history_changed?.(history);
	};

	// what became of a call, from how it ended
	let outcome = (c, why) => {
		if (c.answered)
			return 'answered';
		if (c.dir == 'in')
			return match(why ?? '', /^phone (486|600|603)/) ? 'declined' : 'missed';
		return match(why ?? '', /cancel|hung up/) ? 'cancelled' : 'failed';
	};

	let end_call = (c, why) => {
		if (!c)
			return;
		stop_retx(c);
		for (let k, t in c.otx ?? {})
			stop_retx(t);
		if (c.ptx)
			stop_retx(c.ptx);
		if (c.lan_st)
			stop_retx(c.lan_st);
		if (!c.recorded) {
			c.recorded = true;
			let now = env.now();
			record({ start: c.started ?? now, answered: c.answered, end: now, dir: c.dir,
			         number: c.number, extension: c.ext, result: outcome(c, why), reason: why,
			         codec: c.codec_name ?? c.codec, backend: c.lc || c.media ? 'ue' : 'qmi',
			         packets: c.media ? env.relay.stats?.(c.media) : null });
		}
		if (c.dir == 'in' && !ended_in[c.call_id]) {
			let id = c.call_id;
			c.was_up = (c.state == 'up');
			ended_in[id] = c;
			env.timer(32000, () => { delete ended_in[id]; });
		}
		if (c.media)
			env.relay.stop(c.media);
		else
			env.media.stop(c);
		log('info', sprintf('sipd: call %s ended (%s)', c.call_id, why));
		if (live(c))
			delete calls[c.call_id];
	};

	let hangup_modem = (c) => {
		if (c.lc) {
			if (c.lc.state != 'ended')
				c.lc.hangup();
			return;
		}
		if (c.mid != null && !c.modem_gone)
			env.ims('hangup', { id: c.mid }, () => null);
	};

	// ---- the UE line: SDP and media ---------------------------------------------------

	// the speech codec of an SDP, for the relay's keepalive and the call's
	// record: the first payload type on the audio m-line that is speech (in
	// an answer that is the one in use), its name, clock and framing. Every
	// codec is relayed, so it may be one sipd knows nothing about: name
	// 'unknown' for a dynamic payload type without an rtpmap, and the relay
	// sends no keepalive for a name it does not know (relay.uc ka_frame). A
	// static payload type needs no rtpmap (RFC 3551 6).
	const STATIC_PT = { '0': 'PCMU', '3': 'GSM', '8': 'PCMA', '9': 'G722', '13': 'CN', '18': 'G729' };
	let amr_of = (sdp) => {
		let ml = match(sdp ?? '', /(^|\n)m=audio [0-9]+ RTP\/AVPF? ([^\r\n]*)/);
		for (let pt in split(trim(ml?.[2] ?? ''), /\s+/)) {
			if (!length(pt))
				continue;
			let m = match(sdp, regexp('a=rtpmap:' + pt + ' ([^/\r\n]+)/([0-9]+)'));
			let name = m ? uc(trim(m[1])) : (STATIC_PT[pt] ?? 'unknown');
			if (name == 'TELEPHONE-EVENT' || name == 'CN')
				continue;
			let f = match(sdp, regexp('a=fmtp:' + pt + ' ([^\r\n]*)'));
			return { pt: +pt, rate: m ? +m[2] : 8000, name: name, evs: name == 'EVS',
			         octet: f != null && match(f[1], /octet-align *= *1/) != null };
		}
		return null;
	};

	// the telephone-event payload type of an SDP for a speech clock: the one
	// of the same clock (TS 26.114 6.2.3 pairs them), else the first
	let dtmf_of = (sdp, rate) => {
		let any = null;
		for (let l in split(replace(sdp ?? '', /\r/g, ''), '\n')) {
			let m = match(l, /^a=rtpmap:([0-9]+) telephone-event\/([0-9]+)/i);
			if (!m)
				continue;
			if (+m[2] == rate)
				return { pt: +m[1], rate: +m[2] };
			any ??= { pt: +m[1], rate: +m[2] };
		}
		return any;
	};

	// lan_sdp: what the phone sent (offer or answer); ims_sdp: what the far
	// end on the IMS side sent (its answer or its offer)
	// connected once; a later SDP (the 200 after a 183 with early media, from
	// another media gateway) moves the far ends
	// pt_sdp: where the negotiated AMR comes from, when not ims_sdp (MT: our
	// answer to the network, not its offer with every codec)
	let line_connect = (c, lan_sdp, ims_sdp, pt_sdp) => {
		let a = amr_of(pt_sdp ?? ims_sdp);
		let far = { lan: U.sdp_media(lan_sdp), ims: U.sdp_media(ims_sdp), ims_pt: a?.pt, ims_rate: a?.rate,
		            ims_octet: a?.octet, ims_evs: a?.evs, ims_codec: a?.name };
		far.lan_v = U.sdp_media(lan_sdp, 'video');
		far.ims_v = U.sdp_media(ims_sdp, 'video');
		let te = dtmf_of(pt_sdp ?? ims_sdp, a?.rate ?? 8000);
		far.ims_dtmf_pt = te?.pt;
		far.ims_dtmf_rate = te?.rate;
		if (a)
			c.codec_name = a.name;
		if (c.connected)
			return env.relay.update(c.media, far);
		c.connected = true;
		env.relay.connect(c.media, far);
	};

	// a call is held while either side's latest SDP is not sendrecv; the
	// relay then tolerates silence and keeps the IMS side fed
	let media_held = (c) => {
		let held = U.sdp_dir(c.lan_sdp) != 'sendrecv' || U.sdp_dir(c.ims_sdp) != 'sendrecv';
		if (held == !!c.held)
			return;
		c.held = held;
		log('info', sprintf('sipd: call %s %s', c.call_id, held ? 'held' : 'resumed'));
		env.relay.hold?.(c.media, held);
	};

	let lan_sdp_for = (c, ims_sdp) => U.sdp_relay(ims_sdp, cfg.ip, c.media.lan_port, c.session, null, ++c.sdp_ver,
		c.media.lan_vport);

	// ViLTE: video crosses only when the line takes it (ims_modem option
	// video, which also registers with ;video); then an SDP with video gets
	// the call its second relay stream, once. Without it the video m-line
	// goes across refused (port 0) and the call stays a voice call.
	let video_on = () => !!env.line?.video?.();
	let ensure_video = (c, sdp) => {
		if (video_on() && c.media && !c.media.lan_vport && U.has_video(sdp))
			env.relay.video?.(c.media);
	};

	let answer_sdp = (c) => S.sdp({ ip: cfg.ip, port: c.rtp_port, session: c.session, codecs: [ c.codec ] });

	// a request to the phone inside the dialog (BYE, CANCEL, ACK, re-INVITE);
	// opts: { cseq, branch, headers, body }
	let to_phone = (c, method, opts) => {
		let target = c.remote_contact ?? c.target;
		let hs = [
			[ 'Via', sprintf('SIP/2.0/%s %s;branch=%s;rport', tp(c.addr), me(), opts?.branch ?? branch()) ],
			[ 'Max-Forwards', '70' ],
			[ 'From', c.local ],
			[ 'To', c.remote ],
			[ 'Call-ID', c.call_id ],
			[ 'CSeq', sprintf('%d %s', opts?.cseq ?? ++c.cseq, method) ],
			...(opts?.headers ?? []),
		];

		return S.build(sprintf('%s %s SIP/2.0', method, target), hs, opts?.body ?? '');
	};

	// the relay heard nothing from one side for too long: the call is dead
	// for both, whatever SIP still believes
	let media_dead = (c, side, kind) => {
		if (!live(c))
			return;
		log('warn', sprintf('sipd: call %s: no %s from the %s side, ending it', c.call_id, uc(kind), uc(side)));
		if (!c.bye_sent) {
			c.bye_sent = true;
			send(to_phone(c, 'BYE'), c.addr);
		}
		// the call first: the line's 'ended' must not send a second BYE
		end_call(c, sprintf('no %s from the %s side', uc(kind), uc(side)));
		hangup_modem(c);
	};
	let media_watch = (c) => env.relay.watch?.(c.media, (side, kind) => media_dead(c, side, kind));

	// ---- offers inside a call, both ways (UE line) ------------------------------------
	//
	// sipd answers neither side's re-INVITE or UPDATE with an SDP itself: the
	// offer goes to the other leg and its answer comes back, the SDP relayed
	// as at the setup (sdp_relay: payload types kept, direction kept). That
	// is how a hold (a=sendonly/inactive) and a resume, a codec change after
	// a transfer in the network, or a new media gateway reach the end that
	// has to act on it. Answering here instead, from what sipd last saw,
	// would pick a codec or a direction the other end never agreed to.
	//
	// A refresh without SDP (an UPDATE, or an offerless re-INVITE) stays on
	// its own leg: the offer in our 200 is the other leg's last SDP, and the
	// answer comes in the ACK.
	//
	// One offer at a time per call (RFC 3261 14.1): one that meets another
	// in flight gets 491 Request Pending, and its sender tries again later.
	// Toward the phone it is always a re-INVITE, whatever the network sent:
	// UPDATE is optional for a phone (RFC 3311), INVITE is not.

	let ptx_response = (c, res) => {
		let p = c.ptx;
		stop_retx(p);
		if (res.status < 200)
			return;
		c.ptx = null;
		// a 2xx refreshes the remote target (RFC 3261 12.2.1.2), and its ACK
		// already goes there
		if (res.status < 300 && S.get(res, 'contact'))
			c.remote_contact = S.uri_of(S.get(res, 'contact'));
		let ack = to_phone(c, 'ACK', { cseq: p.cseq, branch: (res.status >= 300) ? p.branch : null });
		if (res.status < 300)
			c.ptx_ack = { cseq: p.cseq, buf: ack };
		send(ack, c.addr);
		p.cb(res);
	};

	// the network's offer (ue/call.uc on_offer); true: answered through respond
	let ims_offer = (c, method, body, respond) => {
		if (!live(c) || c.state != 'up')
			return false;
		let ims_side = (s, v, q, sdp) => U.sdp_relay(sdp, env.line.ue_addr(), c.media.ims_port, s, q, v, c.media.ims_vport);
		if (!body) {
			if (method == 'INVITE')
				respond(200, 'OK', (s, v, q) => ims_side(s, v, q, c.lan_sdp), (ans) => {
					if (!live(c))
						return;
					c.ims_sdp = ans;
					line_connect(c, c.lan_sdp, ans);
					media_held(c);
				});
			else
				respond(200, 'OK', null);
			return true;
		}
		if (c.ptx || (c.lan_st && !c.lan_st.done)) {
			respond(491, 'Request Pending');
			return true;
		}
		ensure_video(c, body);
		let lan_body = lan_sdp_for(c, body);
		if (!lan_body) {
			respond(488, 'Not Acceptable Here');
			return true;
		}
		let p = { method: 'INVITE', cseq: ++c.cseq, branch: branch() };
		p.cb = (res) => {
			if (!live(c))
				return;
			if (!res)
				return respond(500, 'Server Internal Error');
			if (res.status >= 300)
				return respond(res.status, res.reason ?? 'Not Acceptable');
			let ans = length(res.body ?? '') ? res.body : c.lan_sdp;
			if (!U.sdp_relay(ans, '::1', 1, 1))
				return respond(488, 'Not Acceptable Here');
			c.ims_sdp = body;
			c.lan_sdp = ans;
			// the payload type the network gets is the phone's answer's
			line_connect(c, ans, body, ans);
			media_held(c);
			respond(200, 'OK', (s, v, q) => ims_side(s, v, q, ans));
		};
		c.ptx = p;
		let req = to_phone(c, 'INVITE', { cseq: p.cseq, branch: p.branch, body: lan_body, headers: [
			[ 'Contact', our_contact(c.addr) ], [ 'Content-Type', 'application/sdp' ] ] });
		retransmit(p, req, c.addr, () => {
			if (c.ptx !== p)
				return;
			c.ptx = null;
			p.cb(null);
		});
		return true;
	};

	// the phone's re-INVITE or UPDATE in a call
	let lan_offer = (c, req, from) => {
		let br = S.param(S.all(req, 'via')[0], 'branch');
		let st = c.lan_st;
		if (st && st.branch == br) {            // a retransmission
			if (st.last)
				send(st.last, c.addr);
			return;
		}
		if (from.address != c.addr?.address)
			return send(S.response(req, 403, 'Forbidden'), source(from));
		if (c.state != 'up' || !c.lc || c.lc.state != 'confirmed' || c.ptx || (st && !st.done))
			return send(S.response(req, 491, 'Request Pending'), source(from));
		if (st)
			stop_retx(st);
		let cs = S.cseq(req);
		st = { branch: br, cseq: cs?.seq, method: req.method, done: false, last: null, on_ack: null };
		c.lan_st = st;
		if (S.get(req, 'contact'))
			c.remote_contact = S.uri_of(S.get(req, 'contact'));
		let respond = (status, reason, body) => {
			if (c.lan_st !== st || st.done)
				return;
			st.done = true;
			let ex = [ [ 'Contact', our_contact(c.addr) ] ];
			if (body)
				push(ex, [ 'Content-Type', 'application/sdp' ]);
			st.last = S.response(req, status, reason, { headers: ex }, body ?? '');
			if (req.method == 'INVITE' && status < 300)
				retransmit(st, st.last, c.addr, () => log('warn', sprintf('sipd: call %s: no ACK for the 200 to a re-INVITE', c.call_id)));
			else
				send(st.last, c.addr);
		};
		if (req.method == 'INVITE') {
			st.last = S.response(req, 100, 'Trying');
			send(st.last, c.addr);
		}
		if (!length(req.body ?? '')) {
			if (req.method == 'INVITE')
				st.on_ack = (ans) => {
					if (!live(c))
						return;
					c.lan_sdp = ans;
					line_connect(c, ans, c.ims_sdp);
					media_held(c);
				};
			return respond(200, 'OK', req.method == 'INVITE' ? lan_sdp_for(c, c.ims_sdp) : null);
		}
		if (!U.sdp_relay(req.body, '::1', 1, 1))
			return respond(488, 'Not Acceptable Here');
		ensure_video(c, req.body);
		let ok = c.lc.reoffer(req.method,
			(s, v, q) => U.sdp_relay(req.body, env.line.ue_addr(), c.media.ims_port, s, q, v, c.media.ims_vport), (r) => {
			if (!live(c))
				return;
			if (!r)
				return respond(408, 'Request Timeout');
			if (r.status >= 300)
				return respond(r.status, r.reason ?? 'Not Acceptable');
			c.lan_sdp = req.body;
			if (length(r.body ?? ''))
				c.ims_sdp = r.body;
			line_connect(c, c.lan_sdp, c.ims_sdp);
			media_held(c);
			respond(200, 'OK', lan_sdp_for(c, c.ims_sdp));
		});
		if (!ok)
			respond(491, 'Request Pending');
	};

	// ---- transfer (ECT, TS 24.629) -------------------------------------------------------
	//
	// The phone transfers with a REFER in the call (RFC 3515); sipd places it
	// in the IMS dialog of that call, where the network's ECT service does
	// the transfer. Blind: Refer-To names the target, which goes to the IMS
	// side as a tel URI (the same E.164 rule as dialling). Consultative (RFC
	// 5589): Refer-To carries ?Replaces= with the phone's OTHER call to sipd;
	// sipd names that call's IMS dialog instead, the one the network knows
	// (RFC 3891: to-tag = the remote party's, from-tag = ours). The network's
	// answer goes back to the phone as the REFER's response, its NOTIFYs
	// (sipfrag progress) as NOTIFYs in the phone's dialog. After a transfer
	// the network ends our dialogs with BYE, which reaches the phone as for
	// any call. An operator without ECT answers 403/405/501, and the phone
	// gets that status.

	let pct_decode = (v) => replace(v, /%([0-9A-Fa-f][0-9A-Fa-f])/g, (m, h) => chr(hex(h)));
	let pct_encode = (v) => replace(v, /[^A-Za-z0-9._~!*'()+-]/g, (ch) => sprintf('%%%02X', ord(ch)));

	// a request to the phone that is resent until its final response (the
	// response is matched by CSeq in on_response)
	let to_phone_tx = (c, method, opts) => {
		let cseq = ++c.cseq;
		let t = { method: method };
		c.otx ??= {};
		c.otx[sprintf('%d', cseq)] = t;
		retransmit(t, to_phone(c, method, { ...opts, cseq: cseq }), c.addr, () => {
			delete c.otx?.[sprintf('%d', cseq)];
		});
	};

	let notify_phone = (c, n) => {
		if (!live(c))
			return;
		to_phone_tx(c, 'NOTIFY', { body: n.body ?? '', headers: [
			[ 'Contact', our_contact(c.addr) ], [ 'Event', n.event ?? 'refer' ],
			[ 'Subscription-State', n.state ?? 'active' ],
			[ 'Content-Type', n.type ?? 'message/sipfrag;version=2.0' ] ] });
	};

	let lan_refer = (c, req, from) => {
		let br = S.param(S.all(req, 'via')[0], 'branch');
		let rf = c.refer_st;
		if (rf && rf.branch == br) {            // a retransmission
			if (rf.last)
				send(rf.last, c.addr);
			return;
		}
		let fail = (st, why) => send(S.response(req, st, why[0], { headers: why[1] ? [
			[ 'Warning', sprintf('399 wwand-ims "%s"', why[1]) ] ] : [] }), source(from));
		if (!from_phone(c, from))
			return fail(403, [ 'Forbidden' ]);
		if (c.state != 'up' || !c.lc || c.lc.state != 'confirmed')
			return fail(491, [ 'Request Pending', 'the call is not established' ]);
		if (rf && !rf.last)
			return fail(491, [ 'Request Pending', 'a transfer is under way' ]);
		let uri = S.uri_of(S.get(req, 'refer-to') ?? '');
		let qm = index(uri, '?');
		let base = (qm >= 0) ? substr(uri, 0, qm) : uri;
		let rep = (qm >= 0) ? match(substr(uri, qm + 1), /(^|&)Replaces=([^&]*)/i) : null;
		let target;
		if (rep) {
			let other = calls[split(pct_decode(rep[2]), ';')[0]];
			if (!other || other === c || !other.lc || other.lc.state != 'confirmed')
				return fail(481, [ 'Call/Transaction Does Not Exist', 'Replaces names no established call of ours' ]);
			let d = other.lc.dialog_id();
			target = sprintf('<%s?Replaces=%s>', d.remote_uri,
				pct_encode(sprintf('%s;to-tag=%s;from-tag=%s', d.call_id, d.remote_tag, d.local_tag)));
		}
		else {
			let user = split(S.parse_uri(base)?.user ?? '', ';')[0];
			let tel = U.tel(user);
			if (!tel)
				return fail(484, [ 'Address Incomplete', 'transfer target must be an E.164 number' ]);
			target = sprintf('<%s>', tel);
		}
		rf = { branch: br, last: null };
		c.refer_st = rf;
		c.lc.on_notify = (n) => notify_phone(c, n);
		log('info', sprintf('sipd: call %s: transfer %s to %s', c.call_id, rep ? 'consultative' : 'blind', target));
		let ok = c.lc.refer(target, (r) => {
			if (!live(c) || c.refer_st !== rf)
				return;
			rf.last = S.response(req, r?.status ?? 408, r ? (r.reason ?? 'Refer') : 'Request Timeout',
				{ headers: [ [ 'Contact', our_contact(c.addr) ] ] });
			send(rf.last, c.addr);
		});
		if (!ok) {
			c.refer_st = null;
			fail(491, [ 'Request Pending' ]);
		}
	};

	// ---- DTMF from a phone that sends it in SIP INFO ---------------------------------
	//
	// IMS carries DTMF as RFC 4733 events in the RTP only (TS 26.114 6.2.3);
	// a phone or PBX that sends RFC 4733 itself is relayed 1:1 and never
	// comes here. One configured for SIP INFO (application/dtmf-relay, as
	// Cisco and most PBXs send it, or application/dtmf, RFC 6086 legacy) gets
	// its digit put into the IMS stream by the relay. An INFO without a body
	// is a keepalive some phones send: 200.

	const DTMF_EV = { '*': 10, '#': 11, 'A': 12, 'B': 13, 'C': 14, 'D': 15 };

	let lan_info = (c, req, from) => {
		let ct = lc(S.get(req, 'content-type') ?? '');
		let body = trim(req.body ?? '');
		if (from.address != c.addr?.address)
			return send(S.response(req, 403, 'Forbidden'), source(from));
		if (!length(body))
			return send(S.response(req, 200, 'OK'), source(from));
		let sig = null, dur = 160;
		if (index(ct, 'application/dtmf-relay') == 0) {
			sig = match(body, /Signal *= *([^\r\n ]+)/i)?.[1];
			let d = match(body, /Duration *= *([0-9]+)/i);
			if (d)
				dur = +d[1];
		}
		else if (index(ct, 'application/dtmf') == 0)
			sig = body;
		else
			return send(S.response(req, 415, 'Unsupported Media Type', { headers: [
				[ 'Accept', 'application/dtmf-relay, application/dtmf' ] ] }), source(from));
		sig = uc(sig ?? '');
		let ev = match(sig, /^[0-9]+$/) ? +sig : DTMF_EV[sig];
		if (ev == null || ev > 15)
			return send(S.response(req, 400, 'Bad Request'), source(from));
		// a digit shorter than two packets is not heard, one longer than a
		// few seconds is a stuck key
		dur = min(max(dur, 40), 5000);
		if (c.state != 'up' || !c.media || !env.relay.dtmf?.(c.media, ev, dur))
			return send(S.response(req, 488, 'Not Acceptable Here', { headers: [
				[ 'Warning', '399 wwand-ims "no telephone-event negotiated with the network"' ] ] }), source(from));
		log('debug', sprintf('sipd: call %s: DTMF %s (%d ms) from INFO', c.call_id, sig, dur));
		send(S.response(req, 200, 'OK'), source(from));
	};

	// ---- outgoing over the UE line ------------------------------------------------

	let line_out_event, out_line;

	line_out_event = (c, ev, d) => {
		if (!live(c))
			return;
		if ((ev == 'ringing' || ev == 'progress') && c.state != 'up') {
			if (d?.body) {
				// early media (ringback, announcements): 183 with the relayed SDP
				line_connect(c, c.req.body, d.body);
				c.state = 'early';
				c.last = S.response(c.req, 183, 'Session Progress', { to_tag: c.local_tag, headers: [
					[ 'Contact', our_contact(c.addr) ], [ 'Content-Type', 'application/sdp' ] ] }, lan_sdp_for(c, d.body));
				send(c.last, c.addr);
			}
			else if (ev == 'ringing' && c.state == 'trying') {
				c.state = 'ringing';
				c.last = S.response(c.req, 180, 'Ringing', { to_tag: c.local_tag,
					headers: [ [ 'Contact', our_contact(c.addr) ] ] });
				send(c.last, c.addr);
			}
			return;
		}
		if (ev == 'answered' && c.state != 'up') {
			c.state = 'up';
			c.answered ??= env.now();
			c.lan_sdp = c.req.body;
			c.ims_sdp = d?.body;
			line_connect(c, c.req.body, d?.body);
			media_held(c);
			media_watch(c);
			c.last = S.response(c.req, 200, 'OK', { to_tag: c.local_tag, headers: [
				[ 'Contact', our_contact(c.addr) ], [ 'Content-Type', 'application/sdp' ] ] }, lan_sdp_for(c, d?.body));
			retransmit(c, c.last, c.addr, () => {
				hangup_modem(c);
				end_call(c, 'no ACK');
			});
			return;
		}
		if (ev == 'ended') {
			if (c.state != 'up') {
				let st = d?.status;
				// the network's final status for the phone; an auth challenge or
				// a server error of the IMS side means "not now" to it
				if (st == null || st < 400 || st == 401 || st == 407)
					st = 480;
				c.last = S.response(c.req, st, d?.phrase ?? 'Temporarily Unavailable', { to_tag: c.local_tag,
					headers: d?.warning ? [ [ 'Warning', d.warning ] ] : [] });
				send(c.last, c.addr);
			}
			else if (!c.bye_sent) {
				c.bye_sent = true;
				send(to_phone(c, 'BYE'), c.addr);
			}
			end_call(c, 'IMS side ended (' + (d?.reason ?? '?') + ')');
		}
	};

	out_line = (req, from, number, who) => {
		if (!env.line.ready())
			return send(S.response(req, 503, 'Service Unavailable', { to_tag: tag(), headers: [
				[ 'Warning', '399 wwand-ims "IMS not registered"' ] ] }), source(from));
		if (!U.sdp_relay(req.body, '::1', 1, 1))
			return send(S.response(req, 488, 'Not Acceptable Here', { to_tag: tag(), headers: [
				[ 'Warning', '305 wwand-ims "the offer carries no audio codec"' ] ] }), source(from));
		let m = env.relay.alloc();
		if (m && video_on() && U.has_video(req.body))
			env.relay.video?.(m);
		if (!m)
			return send(S.response(req, 503, 'Service Unavailable', { to_tag: tag() }), source(from));

		let c = {
			dir: 'out', req: req, addr: source(from), call_id: S.get(req, 'call-id'),
			local_tag: tag(), number: number, session: 1 + (env.now() % 100000), sdp_ver: 0,
			cseq: 0, state: 'trying', remote_contact: S.uri_of(S.get(req, 'contact')), media: m,
		};
		c.local = S.get(req, 'to') + ';tag=' + c.local_tag;
		c.remote = S.get(req, 'from');
		calls[c.call_id] = c;
		c.started = env.now();
		c.ext = who;
		send(S.response(req, 100, 'Trying'), c.addr);

		// CLIR: the PBX/Asterisk withholds the caller's number either with a
		// Privacy header (id/user/header per RFC 3323) or an anonymous From.
		// Pass that on so the IMS UE sends Privacy: id and an anonymous From
		// while P-Preferred-Identity still carries our real IMPU (ue/call.uc).
		let privacy = false;
		let priv = S.get(req, 'privacy');
		if (priv)
			for (let tok in split(priv, ';'))
				if (index([ 'id', 'user', 'header' ], lc(trim(tok))) >= 0)
					privacy = true;
		if (!privacy) {
			let fu = S.parse_uri(S.uri_of(S.get(req, 'from') ?? ''))?.user;
			privacy = lc(fu ?? '') == 'anonymous';
		}
		log('info', sprintf('sipd: outgoing call to %s over the IMS UE%s', number, privacy ? ' (CLIR)' : ''));

		let ims_session = 1 + (env.now() % 100000);
		c.lc = env.line.dial(number, (ev, d) => line_out_event(c, ev, d), {
			ims_port: m.ims_port, ims_vport: m.ims_vport, privacy: privacy, session: ims_session,
			offer: (qos, ver) => U.sdp_relay(req.body, env.line.ue_addr(), m.ims_port, ims_session, qos, ver, m.ims_vport),
		});
		if (c.lc)
			c.lc.on_offer = (method, body, respond) => ims_offer(c, method, body, respond);
		if (!c.lc) {
			c.last = S.response(req, 503, 'Service Unavailable', { to_tag: c.local_tag });
			send(c.last, c.addr);
			end_call(c, 'dial failed');
		}
	};

	// ---- incoming over the UE line -----------------------------------------------------

	// whether an incoming call can be taken: null, or the response that turns
	// it away (logged and recorded as missed here). The UE asks this before
	// it answers the network (line_ue admit), so a call with no phone to
	// ring sets up nothing and the network's forwarding takes it.
	let line_refuse = (number) => {
		let user = registered();
		if (user && room())
			return null;
		log('warn', sprintf('sipd: incoming call from %s: %s', number ?? '?', user ? 'busy' : 'no phone registered'));
		let now = env.now();
		record({ start: now, end: now, dir: 'in', number: number, extension: user, result: 'missed',
		         reason: user ? 'busy' : 'no phone registered', backend: 'ue' });
		return user ? { status: 486, reason: 'Busy Here' } : { status: 480, reason: 'Temporarily Unavailable' };
	};

	let on_line_incoming = (inc) => {
		let user = registered();
		let lc = inc.call;

		// admitted a moment ago, so this only fires for a line without admit
		let no = line_refuse(inc.number);
		if (no) {
			lc.reject(no.status, no.reason);
			env.relay.stop(inc.media);
			return;
		}

		let b = bindings[user];
		let c = {
			dir: 'in', lc: lc, media: inc.media, call_id: env.random() + '@' + cfg.ip, local_tag: tag(),
			addr: b.addr, target: b.contact, cseq: 1, state: 'calling',
			session: 1 + (env.now() % 100000), sdp_ver: 0, branch: branch(), number: inc.number,
		};
		let caller = inc.number ?? 'anonymous';

		// To: the number the network called (P-Called-Party-ID), so a PBX can
		// route on it; the Request-URI is the registered contact
		c.local = sprintf('<sip:%s@%s>;tag=%s', caller, cfg.ip, c.local_tag);
		c.remote = sprintf('<sip:%s@%s>', inc.called ?? user, cfg.ip);
		calls[c.call_id] = c;
		c.started = env.now();
		c.ext = user;
		lc.on_offer = (method, body, respond) => ims_offer(c, method, body, respond);

		inc.set((ev, d) => {
			if (!live(c))
				return;
			// the IMS side is ready to alert only now with preconditions:
			// an answer the phone gave meanwhile goes out at this point
			if (ev == 'incoming' && c.want_accept)
				lc.accept();
			if (ev == 'answered' && c.drop_video) {
				c.drop_video = false;
				log('info', sprintf('sipd: call %s: the phone refused the video; dropping it on the network side', c.call_id));
				lc.reoffer('INVITE', (s, v, q) => U.sdp_relay(c.lan_sdp, env.line.ue_addr(), c.media.ims_port, s, q, v), (r) => {
					if (!live(c) || !r || r.status >= 300)
						return;
					if (length(r.body ?? ''))
						c.ims_sdp = r.body;
					line_connect(c, c.lan_sdp, c.ims_sdp);
				});
			}
			if (ev == 'ended') {
				if (c.state != 'up')
					send(to_phone(c, 'CANCEL', { cseq: 1, branch: c.branch }), c.addr);
				else if (!c.bye_sent) {
					c.bye_sent = true;
					send(to_phone(c, 'BYE'), c.addr);
				}
				end_call(c, 'IMS side ended (' + (d?.reason ?? '?') + ')');
			}
		});

		// a forwarded call (e.g. a landline diverted to this number): the
		// network's History-Info as it came, and Diversion headers from it
		// (or the network's own Diversion), so the phone or PBX sees who
		// forwarded and why (Asterisk: REDIRECTING(from-num), (reason))
		let redir = [];
		if (cfg.redirect_info !== false) {
			let divs = length(inc.diversion ?? []) ? inc.diversion
				: S.diversion_headers(S.diversions(S.history_info(inc.history)), cfg.ip);
			for (let d in divs)
				push(redir, [ 'Diversion', d ]);
			for (let h in inc.history ?? [])
				push(redir, [ 'History-Info', h ]);
			if (length(divs))
				log('info', sprintf('sipd: call from %s diverted: %s', caller, join(', ', divs)));
		}

		let offer = lan_sdp_for(c, lc.answer);
		c.invite = S.build(sprintf('INVITE %s SIP/2.0', c.target), [
			[ 'Via', sprintf('SIP/2.0/%s %s;branch=%s;rport', tp(c.addr), me(), c.branch) ],
			[ 'Max-Forwards', '70' ],
			[ 'From', c.local ],
			[ 'To', c.remote ],
			[ 'Call-ID', c.call_id ],
			[ 'CSeq', '1 INVITE' ],
			[ 'Contact', our_contact(c.addr) ],
			...redir,
			[ 'Content-Type', 'application/sdp' ],
		], offer);

		log('info', sprintf('sipd: incoming call from %s to %s over the IMS UE', caller, user));
		retransmit(c, c.invite, c.addr, () => {
			end_call(c, 'phone did not answer the INVITE');
			// "not reachable", not the 603 Decline a hangup would send
			if (lc.state == 'incoming')
				lc.reject(480, 'Temporarily Unavailable');
			else
				lc.hangup();
		});
	};

	// the phone's final answer to an incoming call over the UE line
	let line_in_answer = (c, res, from) => {
		if (res.status >= 300) {
			log('info', sprintf('sipd: phone declined with %d', res.status));
			let st = (res.status == 486 || res.status == 600 || res.status == 603) ? res.status : 480;
			c.lc.reject(st, res.reason);
			return end_call(c, sprintf('phone %d', res.status));
		}
		if (!U.sdp_relay(res.body, '::1', 1, 1)) {
			send(to_phone(c, 'BYE'), c.addr);
			hangup_modem(c);
			return end_call(c, 'no relayable codec in the phone\'s answer');
		}
		c.state = 'up';
		c.answered ??= env.now();
		c.lan_sdp = res.body;
		c.ims_sdp = c.lc.offer;
		// the UE answered the network's video before the phone was asked
		// (option video); a phone that refuses it gets it taken off the
		// network side once the call is confirmed (on 'answered')
		c.drop_video = U.has_video(c.lc.answer) && !U.has_video(res.body);
		line_connect(c, res.body, c.lc.offer, c.lc.answer);
		media_held(c);
		media_watch(c);
		if (!c.lc.accept())
			c.want_accept = true;    // preconditions still running: on 'incoming'
	};

	// ---- outgoing: phone -> modem ----------------------------------------------

	let on_invite = (req, from) => {
		let c0 = calls[S.get(req, 'call-id') ?? ''];
		let to_tag = S.param(S.get(req, 'to'), 'tag');
		// a re-INVITE: an offer inside a running call
		if (c0 && to_tag != null)
			return from_phone(c0, from) ? lan_offer(c0, req, from) : not_phone(req, from);
		if (to_tag != null)
			return send(S.response(req, 481, 'Call/Transaction Does Not Exist'), source(from));
		// a retransmission of the INVITE we are handling: repeat our answer
		if (c0) {
			if (c0.dir == 'out' && c0.last)
				send(c0.last, c0.addr);
			return;
		}

		let who = authenticate(req, from, 'proxy-authorization', 407, 'Proxy Authentication Required',
		                       'Proxy-Authenticate');
		if (!who)
			return;

		let ruri = S.parse_uri(req.uri);
		let number = ruri?.user;

		if (!number || !match(number, /^\+?[0-9*#]{3,32}$/))
			return send(S.response(req, 484, 'Address Incomplete', { to_tag: tag() }), source(from));
		if (!room())
			return send(S.response(req, 486, 'Busy Here', { to_tag: tag() }), source(from));

		if (env.line)
			return out_line(req, from, number, who);

		let offer = S.sdp_parse(req.body);
		let codec = S.sdp_pick(offer, cfg.codecs);

		if (!codec)
			return send(S.response(req, 488, 'Not Acceptable Here', { to_tag: tag() }), source(from));

		let c = {
			dir: 'out', req: req, addr: source(from), call_id: S.get(req, 'call-id'),
			local_tag: tag(), number: number, codec: codec, session: 1 + (env.now() % 100000),
			remote_rtp: { address: offer.ip ?? from.address, port: offer.port },
			dtmf_pt: offer.dtmf_pt, cseq: 0, state: 'trying',
			remote_contact: S.uri_of(S.get(req, 'contact')),
		};
		c.local = S.get(req, 'to') + ';tag=' + c.local_tag;
		c.remote = S.get(req, 'from');
		calls[c.call_id] = c;
		c.started = env.now();
		c.ext = who;

		c.rtp_port = env.media.start(c);
		send(S.response(req, 100, 'Trying'), c.addr);
		log('info', sprintf('sipd: outgoing call to %s (%s)', number, codec));

		env.ims('dial', { number: number }, (err, res) => {
			if (!live(c))
				return;
			if (err || res?.id == null) {
				c.last = S.response(req, 503, 'Service Unavailable', { to_tag: c.local_tag });
				send(c.last, c.addr);
				return end_call(c, 'dial failed');
			}
			c.mid = res.id;
		});
	};

	let out_event = (c, mc) => {
		if (mc.state == 'alerting' && c.state == 'trying') {
			c.state = 'ringing';
			c.last = S.response(c.req, 180, 'Ringing', { to_tag: c.local_tag,
				headers: [ [ 'Contact', our_contact(c.addr) ] ] });
			send(c.last, c.addr);
		}
		else if (mc.state == 'conversation' && (c.state == 'trying' || c.state == 'ringing')) {
			c.state = 'up';
			c.answered ??= env.now();
			env.media.connect(c);
			c.last = S.response(c.req, 200, 'OK', { to_tag: c.local_tag, headers: [
				[ 'Contact', our_contact(c.addr) ], [ 'Content-Type', 'application/sdp' ] ] }, answer_sdp(c));
			// until the ACK (RFC 3261 13.3.1.4); without one, end the call
			retransmit(c, c.last, c.addr, () => {
				hangup_modem(c);
				end_call(c, 'no ACK');
			});
		}
	};

	// ---- incoming: modem -> phone -------------------------------------------------

	let in_start = (mc) => {
		let user = registered();

		if (!user) {
			log('warn', sprintf('sipd: incoming call from %s, no phone registered', mc.number ?? '?'));
			let now = env.now();
			record({ start: now, end: now, dir: 'in', number: mc.number, result: 'missed',
			         reason: 'no phone registered', backend: 'qmi' });
			return;
		}

		let b = bindings[user];
		let c = {
			dir: 'in', mid: mc.id, call_id: env.random() + '@' + cfg.ip, local_tag: tag(),
			addr: b.addr, target: b.contact, cseq: 1, state: 'calling', codec: null,
			session: 1 + (env.now() % 100000), branch: branch(), number: mc.number,
		};
		let caller = mc.number ?? 'anonymous';

		c.local = sprintf('<sip:%s@%s>;tag=%s', caller, cfg.ip, c.local_tag);
		c.remote = sprintf('<sip:%s@%s>', user, cfg.ip);
		calls[c.call_id] = c;
		c.started = env.now();
		c.ext = user;
		c.rtp_port = env.media.start(c);

		let offer = S.sdp({ ip: cfg.ip, port: c.rtp_port, session: c.session, codecs: cfg.codecs });
		c.invite = S.build(sprintf('INVITE %s SIP/2.0', c.target), [
			[ 'Via', sprintf('SIP/2.0/%s %s;branch=%s;rport', tp(c.addr), me(), c.branch) ],
			[ 'Max-Forwards', '70' ],
			[ 'From', c.local ],
			[ 'To', c.remote ],
			[ 'Call-ID', c.call_id ],
			[ 'CSeq', '1 INVITE' ],
			[ 'Contact', our_contact(c.addr) ],
			[ 'Content-Type', 'application/sdp' ],
		], offer);

		log('info', sprintf('sipd: incoming call from %s to %s', caller, user));
		// Timer A/B (RFC 3261 17.1.1.2): resend until a response
		retransmit(c, c.invite, c.addr, () => {
			hangup_modem(c);
			end_call(c, 'phone did not answer the INVITE');
		});
	};

	// the phone's final answer to the INVITE of a call that is over already
	let late_final = (c, res) => {
		c.remote = S.get(res, 'to');
		if (S.get(res, 'contact'))
			c.remote_contact = S.uri_of(S.get(res, 'contact'));
		send(to_phone(c, 'ACK', { cseq: 1, branch: (res.status >= 300) ? c.branch : null }), c.addr);
		// it answered while our CANCEL was on the way: that dialog ends at
		// once (a 200 of a call that was up is only a retransmission)
		if (res.status < 300 && !c.was_up && !c.bye_sent) {
			c.bye_sent = true;
			send(to_phone(c, 'BYE'), c.addr);
		}
	};

	let on_response = (res, from) => {
		let cs = S.cseq(res);
		let id = S.get(res, 'call-id') ?? '';
		let c = calls[id];
		// a running call first; an ended one only for what is not its
		let late = !c ? ended_in[id] : null;

		if (late && cs?.method == 'INVITE' && cs.seq == 1 && res.status >= 200)
			return late_final(late, res);
		if (!c || cs == null)
			return;
		// the answer to a NOTIFY we passed to the phone: no more resending
		let ot = c.otx?.[sprintf('%d', cs.seq)];
		if (ot && cs.method == ot.method) {
			if (res.status >= 200) {
				stop_retx(ot);
				delete c.otx[sprintf('%d', cs.seq)];
			}
			return;
		}
		// the answer to an offer we passed to the phone
		if (c.ptx && cs.seq == c.ptx.cseq && cs.method == c.ptx.method)
			return ptx_response(c, res);
		if (c.ptx_ack && cs.seq == c.ptx_ack.cseq && cs.method == 'INVITE' && res.status >= 200 && res.status < 300)
			return send(c.ptx_ack.buf, c.addr);    // its 2xx again: our ACK was lost
		if (c.dir != 'in' || cs.method != 'INVITE' || cs.seq != 1)
			return;

		stop_retx(c);
		c.remote = S.get(res, 'to');
		if (S.get(res, 'contact'))
			c.remote_contact = S.uri_of(S.get(res, 'contact'));

		if (res.status < 200)
			return;

		// ACK every final response (2xx: new transaction, RFC 3261 13.2.2.4;
		// others: the same branch, 17.1.1.3)
		let ack = to_phone(c, 'ACK', { cseq: 1, branch: (res.status >= 300) ? c.branch : null });

		send(ack, c.addr);
		if (c.state == 'up')
			return;	// a retransmitted 200 OK

		if (c.lc)
			return line_in_answer(c, res, from);

		if (res.status >= 300) {
			log('info', sprintf('sipd: phone declined with %d', res.status));
			hangup_modem(c);
			return end_call(c, sprintf('phone %d', res.status));
		}

		let ans = S.sdp_parse(res.body);
		c.codec = S.sdp_pick(ans, cfg.codecs);
		if (!c.codec) {
			send(to_phone(c, 'BYE'), c.addr);
			hangup_modem(c);
			return end_call(c, 'no common codec');
		}

		c.remote_rtp = { address: ans.ip ?? from.address, port: ans.port };
		c.dtmf_pt = ans.dtmf_pt;
		c.state = 'up';
		c.answered ??= env.now();
		env.media.connect(c);
		env.ims('answer', { id: c.mid }, (err) => {
			if (err && live(c)) {
				send(to_phone(c, 'BYE'), c.addr);
				end_call(c, 'answer failed');
			}
		});
	};

	// ---- requests inside a call ------------------------------------------------------

	let in_dialog = (req) => calls[S.get(req, 'call-id') ?? ''];


	let on_cancel = (req, from) => {
		let c = in_dialog(req);

		if (!c || c.dir != 'out') {
			return send(S.response(req, 481, 'Call/Transaction Does Not Exist'), source(from));
		}
		if (!from_phone(c, from))
			return not_phone(req, from);
		send(S.response(req, 200, 'OK'), source(from));
		if (c.state != 'up') {
			c.last = S.response(c.req, 487, 'Request Terminated', { to_tag: c.local_tag });
			send(c.last, c.addr);
			// the call first: the line's 'ended' must not send a second final
			end_call(c, 'cancelled by the phone');
			hangup_modem(c);
		}
	};

	let on_bye = (req, from) => {
		let c = in_dialog(req);
		if (!c)
			return send(S.response(req, 481, 'Call/Transaction Does Not Exist'), source(from));
		if (!from_phone(c, from))
			return not_phone(req, from);

		send(S.response(req, 200, 'OK'), source(from));
		end_call(c, 'phone hung up');
		hangup_modem(c);
	};

	let on_ack = (req) => {
		let c = in_dialog(req);
		if (!c)
			return;
		let cs = S.cseq(req);
		// the ACK of our 200 to the phone's re-INVITE; an offerless one
		// carries the phone's answer
		if (c.lan_st && c.lan_st.method == 'INVITE' && cs?.seq == c.lan_st.cseq) {
			stop_retx(c.lan_st);
			let cb = c.lan_st.on_ack;
			c.lan_st.on_ack = null;
			if (cb && length(req.body ?? ''))
				cb(req.body);
			return;
		}
		if (c.dir == 'out')
			stop_retx(c);
	};

	// ---- modem events ------------------------------------------------------------------

	// data = { modem, calls: [ { id, state, direction, number, ... } ] }
	let on_call_event = (data) => {
		if (data?.modem != cfg.modem)
			return;

		let mcs = data.calls ?? [];
		let c = oldest();

		// an incoming call nobody is handling yet
		if (!c)
			for (let mc in mcs)
				if (mc.direction == 'mt' && (mc.state == 'incoming' || mc.state == 'waiting'))
					return in_start(mc);

		if (!c)
			return;

		let mc = null;
		for (let x in mcs)
			if (c.mid != null && x.id == c.mid)
				mc = x;

		// the outgoing call's id is not known before the dial answers; its
		// first events still belong to it
		if (!mc && c.dir == 'out' && c.mid == null)
			for (let x in mcs)
				if (x.direction == 'mo')
					mc = x;

		let gone = !mc || mc.state == 'end' || mc.state == 'disconnecting';

		if (gone) {
			if (c.mid == null && !mc)
				return;
			c.modem_gone = true;
			if (c.dir == 'out' && c.state != 'up') {
				// the network refused or the callee did not answer
				c.last = S.response(c.req, 480, 'Temporarily Unavailable', { to_tag: c.local_tag,
					headers: mc?.end_reason != null
						? [ [ 'Reason', sprintf('Q.850;cause=16;text="modem end reason %d"', mc.end_reason) ] ]
						: [] });
				send(c.last, c.addr);
			}
			else if (c.dir == 'in' && c.state != 'up')
				send(to_phone(c, 'CANCEL', { cseq: 1, branch: c.branch }), c.addr);
			else
				send(to_phone(c, 'BYE'), c.addr);
			return end_call(c, 'modem call ended');
		}

		if (c.dir == 'out')
			out_event(c, mc);
	};

	// ---- dispatch --------------------------------------------------------------------------

	let on_packet = (buf, from) => {
		let msg = S.parse(buf);

		if (!msg)
			return;
		if (msg.status != null)
			return on_response(msg, from);

		switch (msg.method) {
		case 'REGISTER': return on_register(msg, from);
		case 'INVITE':   return on_invite(msg, from);
		case 'ACK':      return on_ack(msg);
		case 'CANCEL':   return on_cancel(msg, from);
		case 'BYE':      return on_bye(msg, from);
		case 'REFER': {
			let c = in_dialog(msg);
			return c ? lan_refer(c, msg, from)
				: send(S.response(msg, 481, 'Call/Transaction Does Not Exist'), source(from));
		}
		case 'INFO': {
			let c = in_dialog(msg);
			if (c && !from_phone(c, from))
				return not_phone(msg, from);
			return c ? lan_info(c, msg, from)
				: send(S.response(msg, 481, 'Call/Transaction Does Not Exist'), source(from));
		}
		case 'NOTIFY':
			// a phone has nothing to notify sipd of; answered so it stops
			return send(S.response(msg, 200, 'OK'), source(from));
		case 'UPDATE': {
			let c = in_dialog(msg);
			if (c && !from_phone(c, from))
				return not_phone(msg, from);
			return c ? lan_offer(c, msg, from)
				: send(S.response(msg, 481, 'Call/Transaction Does Not Exist'), source(from));
		}
		case 'OPTIONS':
			return send(S.response(msg, 200, 'OK', { to_tag: tag(), headers: [
				[ 'Allow', 'INVITE, ACK, CANCEL, BYE, UPDATE, REFER, INFO, OPTIONS, REGISTER' ] ] }), source(from));
		default:
			return send(S.response(msg, 501, 'Not Implemented', { to_tag: tag() }), source(from));
		}
	};

	let summary = (c) => c ? {
		dir: c.dir, number: c.number, extension: c.ext, state: c.state, held: !!c.held,
		video: !!c.media?.lan_vport && U.has_video(c.lan_sdp) && U.has_video(c.ims_sdp),
		start: c.started, answered: c.answered, codec: c.codec_name ?? c.codec,
		backend: c.lc || c.media ? 'ue' : 'qmi',
		packets: c.media ? env.relay.stats?.(c.media) : null,
	} : null;

	return {
		on_packet: on_packet,
		on_call_event: on_call_event,
		on_line_incoming: on_line_incoming,
		line_admit: (inc) => line_refuse(inc?.number),
		bindings: () => bindings,
		// bindings saved by an earlier run (env.bindings_changed): the ones not
		// expired come back, so a restart does not wait for the next REGISTER;
		// a TCP binding's connection is gone with the old process, so not those
		restore: (saved) => {
			for (let u, b in saved ?? {})
				if (cfg.users[u] && b?.expires > env.now() && b.addr?.transport != 'TCP')
					bindings[u] = b;
			return length(keys(bindings));
		},
		call: () => oldest(),
		// the running calls, for a status page: no SIP internals; current()
		// is the oldest of them (the one a single-call view shows)
		current: () => summary(oldest()),
		calls: () => map(sort(values(calls), (a, b) => (a.started ?? 0) - (b.started ?? 0)), summary),
		history: () => history,
		// a history saved by an earlier run (env.history_changed)
		restore_history: (saved) => {
			history = (type(saved) == 'array')
				? slice(filter(saved, (r) => type(r) == 'object' && r.start != null), 0, HISTORY) : [];
			return length(history);
		},
		// the registered phones: user -> { address, port, transport, expires }
		extensions: () => {
			let out = {}, now = env.now();
			for (let u in sort(keys(cfg.users))) {
				let b = bindings[u];
				out[u] = (b && b.expires > now) ? { registered: true, address: b.addr?.address, port: b.addr?.port,
					transport: b.addr?.transport ?? 'UDP', expires: b.expires - now } : { registered: false };
			}
			return out;
		},
	};
}

return { create: create };
