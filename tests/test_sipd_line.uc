// Host tests for sipd/core.uc with the router's own IMS UE as the line
// (env.line / env.relay, sipd/line_ue.uc and sipd/relay.uc faked): a PBX
// trunk registers, calls go out and come in, the SDP is relayed with its
// payload types.
'use strict';

import { eq, ok, done } from './lib/check.uc';
import * as CALL from 'ue_call';

let S = require('sipd_sip');
let CORE = require('sipd_core');

let PBX = { address: '10.0.248.22', port: 6060 };
let UE = '2a00:20:1::5';
let CRLF = (lines) => join('\r\n', lines);

let sent, timers, clock, rnd, dials, relays, lcs;
let reset = () => { sent = []; timers = []; clock = 1000; rnd = 0; dials = []; relays = []; lcs = []; };
reset();

let line_ready = true, line_video = false;

// a fake ue/call.uc call: what sipd calls on it is recorded
let fake_lc = (o) => {
	let lc = { state: 'calling', did: [], answer: o?.answer, offer: o?.offer, accept_ok: o?.accept_ok ?? true };
	lc.hangup = () => { push(lc.did, 'hangup'); lc.state = 'ended'; return true; };
	lc.accept = () => { push(lc.did, 'accept'); return lc.accept_ok; };
	lc.reject = (st, r) => { push(lc.did, sprintf('reject %d', st)); lc.state = 'ended'; return true; };
	lc.n = length(lcs) + 1;
	lc.refer = (t, cb) => { push(lc.did, 'refer ' + t); lc.rcb = cb; return true; };
	lc.dialog_id = () => ({ call_id: 'ims' + lc.n + '@net', local_tag: 'lt' + lc.n, remote_tag: 'rt' + lc.n,
	                        remote_uri: 'tel:+491555000077' + lc.n });
	lc.reoffer = (m, build, cb) => { push(lc.did, 'reoffer ' + m); lc.re = { build: build, cb: cb }; return lc.reoffer_ok ?? true; };
	push(lcs, lc);
	return lc;
};

let env = {
	cfg: { ip: '192.168.203.245', port: 5060, realm: 'wwand', modem: 'wwmodem0',
	       codecs: [ 'pcma' ], users: { 'asterisk': { password: 'secret' } } },
	send: (text, addr) => push(sent, { msg: S.parse(text), text: text, addr: addr }),
	ims: () => die('the QMI backend must not be used with a line'),
	media: { start: () => die('no media.start'), connect: () => null, stop: () => null },
	line: {
		ready: () => line_ready,
		video: () => line_video,
		ue_addr: () => UE,
		dial: (number, ev, opts) => {
			let lc = fake_lc();
			push(dials, { number: number, ev: ev, opts: opts, lc: lc });
			return lc;
		},
	},
	relay: {
		alloc: () => { let m = { id: length(relays) + 1, lan_port: 40000, ims_port: 40100, did: [] }; push(relays, m); return m; },
		connect: (m, far) => { m.far = far; push(m.did, sprintf('connect lan %s:%d ims %s:%d pt %d', far.lan?.address, far.lan?.port,
			far.ims?.address, far.ims?.port, far.ims_pt)); },
		update: (m, far) => push(m.did, sprintf('update ims %s:%d', far.ims?.address, far.ims?.port)),
		stop: (m) => push(m.did, 'stop'),
		watch: (m, cb) => { m.dead = cb; },
		hold: (m, on) => push(m.did, on ? 'hold' : 'resume'),
		video: (m) => { m.lan_vport = 40002; m.ims_vport = 40102; push(m.did, 'video'); return true; },
		dtmf: (m, ev, dur) => { push(m.did, sprintf('dtmf %d %d', ev, dur)); return m.dtmf_ok ?? true; },
	},
	sdp: { relay: CALL.sdp_relay, media: CALL.sdp_media, dir: CALL.sdp_dir, tel: CALL.tel_uri, has_video: CALL.sdp_has_video },
	timer: (ms, fn) => {
		let t = { ms: ms, fn: fn, cancelled: false };
		t.cancel = () => { t.cancelled = true; };
		push(timers, t);
		return t;
	},
	now: () => clock,
	random: () => sprintf('%016x', ++rnd),
	log: () => null,
};

let last = () => sent[length(sent) - 1]?.msg;
let core = CORE.create(env);

let authorize = (chal, method, uri, user, pass) => {
	let realm = match(chal, /realm="([^"]*)"/)[1];
	let nonce = match(chal, /nonce="([^"]*)"/)[1];
	let ha1 = S.md5(sprintf('%s:%s:%s', user, realm, pass));
	let ha2 = S.md5(sprintf('%s:%s', method, uri));
	let resp = S.md5(sprintf('%s:%s:00000001:abcd:auth:%s', ha1, nonce, ha2));
	return sprintf('Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s", qop=auth, nc=00000001, cnonce="abcd"',
		user, realm, nonce, uri, resp);
};

// ---- the PBX registers (as Asterisk does with a type=registration) --------------

let register = (auth, cseq) => CRLF([
	'REGISTER sip:192.168.203.245 SIP/2.0',
	'Via: SIP/2.0/UDP 10.0.248.22:6060;branch=z9hG4bK-r' + cseq,
	'From: <sip:asterisk@192.168.203.245>;tag=p1', 'To: <sip:asterisk@192.168.203.245>',
	'Call-ID: reg@pbx', 'CSeq: ' + cseq + ' REGISTER', 'Contact: <sip:asterisk@10.0.248.22:6060>',
	'Expires: 600', ...(auth ? [ 'Authorization: ' + auth ] : []), 'Content-Length: 0', '', '' ]);
core.on_packet(register(null, 1), PBX);
let chal = S.get(last(), 'www-authenticate');
core.on_packet(register(authorize(chal, 'REGISTER', 'sip:192.168.203.245', 'asterisk', 'secret'), 2), PBX);
eq(last().status, 200, 'PBX registered');

// ---- outgoing: PBX -> IMS -----------------------------------------------------------

let PBX_OFFER = CRLF([ 'v=0', 'o=- 1 1 IN IP4 10.0.248.22', 's=Asterisk', 'c=IN IP4 10.0.248.22', 't=0 0',
	'm=audio 12000 RTP/AVP 96 97 8 101', 'a=rtpmap:96 AMR-WB/16000', 'a=fmtp:96 octet-align=0',
	'a=rtpmap:97 AMR/8000', 'a=rtpmap:8 PCMA/8000', 'a=rtpmap:101 telephone-event/8000', 'a=fmtp:101 0-16',
	'a=sendrecv', '' ]);

let invite = (auth, cseq, body, cid) => CRLF([
	'INVITE sip:+4915550123456@192.168.203.245 SIP/2.0',
	'Via: SIP/2.0/UDP 10.0.248.22:6060;branch=z9hG4bK-i' + cseq,
	'From: <sip:4952640@10.0.248.22>;tag=a1', 'To: <sip:+4915550123456@192.168.203.245>',
	'Call-ID: ' + (cid ?? 'out1@pbx'), 'CSeq: ' + cseq + ' INVITE', 'Contact: <sip:asterisk@10.0.248.22:6060>',
	...(auth ? [ 'Proxy-Authorization: ' + auth ] : []), 'Content-Type: application/sdp',
	'Content-Length: ' + length(body), '', body ]);

let dial_out = (body, cid) => {
	core.on_packet(invite(null, 1, body, cid), PBX);
	let pc = S.get(last(), 'proxy-authenticate');
	core.on_packet(invite(authorize(pc, 'INVITE', 'sip:+4915550123456@192.168.203.245', 'asterisk', 'secret'), 2, body, cid), PBX);
};

dial_out(PBX_OFFER);
eq(last().status, 100, 'out: 100 Trying');
eq(dials[0]?.number, '+4915550123456', 'out: the line dials the number');
let ims_offer = dials[0].opts.offer(null, 7);
ok(index(ims_offer, 'c=IN IP6 ' + UE) >= 0 && index(ims_offer, 'm=audio 40100 RTP/AVP 96 97 8 101') >= 0 &&
	index(ims_offer, 'a=rtpmap:8 PCMA/8000') >= 0 && index(ims_offer, 'a=fmtp:96 octet-align=0') >= 0,
	'out: IMS offer = the PBX audio (PCMA too), payload types and fmtp kept, our IMS address/port');
ok(index(dials[0].opts.offer({ local: false, remote: false }, 8), 'a=curr:qos local none') >= 0,
	'out: the offer carries preconditions when the UE asks for them');

dials[0].ev('ringing', { status: 180 });
eq(last().status, 180, 'out: 180 to the PBX');

let IMS_ANSWER = CRLF([ 'v=0', 'o=- 1 1 IN IP6 2a01:8f0:400:954::12', 's=-', 'c=IN IP6 2a01:8f0:400:954::12', 't=0 0',
	'm=audio 21870 RTP/AVP 96 101', 'a=rtpmap:96 AMR-WB/16000', 'a=fmtp:96 octet-align=0',
	'a=rtpmap:101 telephone-event/8000', '' ]);
dials[0].ev('answered', { status: 200, body: IMS_ANSWER });
let ok200 = last();
eq(ok200.status, 200, 'out: 200 to the PBX');
ok(index(ok200.body, 'c=IN IP4 192.168.203.245') >= 0 && index(ok200.body, 'm=audio 40000 RTP/AVP 96 101') >= 0,
	'out: PBX answer = the IMS answer on our LAN address and port, payload types kept');
eq(relays[0].did, [ 'connect lan 10.0.248.22:12000 ims 2a01:8f0:400:954::12:21870 pt 96' ],
	'out: the relay connects the PBX media and the IMS far end, keepalive on pt 96');

let bye_of = (cid, ttag) => CRLF([ 'BYE sip:wwand@192.168.203.245 SIP/2.0', 'Via: SIP/2.0/UDP 10.0.248.22:6060;branch=z9hG4bK-b' + cid,
	'From: <sip:4952640@10.0.248.22>;tag=a1', 'To: <sip:+4915550123456@192.168.203.245>;tag=' + ttag,
	'Call-ID: ' + cid, 'CSeq: 99 BYE', 'Content-Length: 0', '', '' ]);
let bye = CRLF([ 'BYE sip:wwand@192.168.203.245 SIP/2.0', 'Via: SIP/2.0/UDP 10.0.248.22:6060;branch=z9hG4bK-b1',
	'From: <sip:4952640@10.0.248.22>;tag=a1', 'To: <sip:+4915550123456@192.168.203.245>;tag=' + S.param(S.get(ok200, 'to'), 'tag'),
	'Call-ID: out1@pbx', 'CSeq: 3 BYE', 'Content-Length: 0', '', '' ]);
core.on_packet(bye, PBX);
eq([ last().status, lcs[0].did, relays[0].did[1] ], [ 200, [ 'hangup' ], 'stop' ], 'out: PBX BYE -> 200, IMS hangup, relay stop');
eq(core.call(), null, 'out: no call left');

// the IMS side refuses: the status goes to the PBX
dial_out(PBX_OFFER, 'out2@pbx');
dials[1].ev('ended', { status: 486, phrase: 'Busy Here', reason: 'rejected' });
eq([ last().status, core.call() ], [ 486, null ], 'out: IMS 486 -> 486 to the PBX');

dial_out(PBX_OFFER, 'out3@pbx');
dials[2].ev('ended', { status: 503, phrase: 'Service Unavailable', reason: 'rejected', warning: '399 x "ASR"' });
eq([ last().status, S.get(last(), 'warning') ], [ 503, '399 x "ASR"' ], 'out: the network status and Warning pass through');

// early media: a 183 with SDP from the IMS side
dial_out(PBX_OFFER, 'out4@pbx');
dials[3].ev('progress', { status: 183, body: IMS_ANSWER });
ok(last().status == 183 && index(last().body, 'm=audio 40000') >= 0, 'out: IMS 183 with SDP -> 183 with SDP (early media)');
// ... and the 200 from another media gateway moves the relay's IMS far end
dials[3].ev('answered', { status: 200, body: replace(IMS_ANSWER, /954::12/g, '954::99') });
eq(relays[length(relays) - 1].did[1], 'update ims 2a01:8f0:400:954::99:21870', 'out: a 200 after early media updates the relay');
dials[3].ev('ended', { status: 487, reason: 'cancelled' });

// G.711 alone (static payload type, no rtpmap): relayed too, the network decides
let n_dials = length(dials);
dial_out(replace(replace(replace(PBX_OFFER, 'RTP/AVP 96 97 8 101', 'RTP/AVP 8 101'), /a=rtpmap:9[67][^\r]*\r\n/g, ''),
	'a=rtpmap:8 PCMA/8000\r\n', ''), 'out5@pbx');
ok(length(dials) == n_dials + 1 && match(dials[n_dials].opts.offer(null, 3), /m=audio 40100 RTP\/AVP 8 101\r/) != null,
	'out: PCMA alone, without an rtpmap -> dialled with it');
dials[n_dials].ev('ended', { status: 488, reason: 'rejected' });
// a codec no IMS network is known to take is relayed all the same: the
// network decides, and b=AS is sized for it (GSM 33 bytes + 60 over IPv6)
n_dials = length(dials);
dial_out(replace(replace(PBX_OFFER, 'RTP/AVP 96 97 8 101', 'RTP/AVP 3 101'), /a=rtpmap:(9[67]|8) [^\r]*\r\n/g, ''), 'out5b@pbx');
ok(length(dials) == n_dials + 1 && match(dials[n_dials].opts.offer(null, 3), /m=audio 40100 RTP\/AVP 3 101\r\nb=AS:38\r/) != null,
	'out: GSM only in the offer -> dialled with it, b=AS for GSM');
dials[n_dials].ev('ended', { status: 488, reason: 'rejected' });
// an offer with no speech at all: refused before the line is asked
n_dials = length(dials);
dial_out(replace(replace(PBX_OFFER, 'RTP/AVP 96 97 8 101', 'RTP/AVP 101'), /a=rtpmap:(9[67]|8) [^\r]*\r\n/g, ''), 'out5c@pbx');
eq([ last().status, length(dials) ], [ 488, n_dials ], 'out: telephone-event only in the offer -> 488, nothing dialled');

line_ready = false;
dial_out(PBX_OFFER, 'out6@pbx');
eq(last().status, 503, 'out: IMS not registered -> 503');
line_ready = true;


// ---- offers inside a call: hold and resume, either way ------------------------------------
dial_out(PBX_OFFER, 'hold1@pbx');
let hd = dials[length(dials) - 1];
hd.ev('answered', { status: 200, body: IMS_ANSWER });
let htag = S.param(S.get(last(), 'to'), 'tag');
let hrl = relays[length(relays) - 1];
hd.lc.state = 'confirmed';
let reinv = (method, cseq, branch, body, src) => CRLF([ method + ' sip:wwand@192.168.203.245 SIP/2.0',
	'Via: SIP/2.0/UDP 10.0.248.22:6060;branch=' + branch,
	'From: <sip:4952640@10.0.248.22>;tag=a1', 'To: <sip:+4915550123456@192.168.203.245>;tag=' + htag,
	'Call-ID: hold1@pbx', 'CSeq: ' + cseq + ' ' + method, 'Contact: <sip:asterisk@10.0.248.22:6060>',
	...(body ? [ 'Content-Type: application/sdp' ] : []), 'Content-Length: ' + length(body ?? ''), '', body ?? '' ]);
let ack_h = (cseq, body) => CRLF([ 'ACK sip:wwand@192.168.203.245 SIP/2.0', 'Via: SIP/2.0/UDP 10.0.248.22:6060;branch=z9hG4bK-ak' + cseq,
	'From: <sip:4952640@10.0.248.22>;tag=a1', 'To: <sip:+4915550123456@192.168.203.245>;tag=' + htag,
	'Call-ID: hold1@pbx', 'CSeq: ' + cseq + ' ACK', ...(body ? [ 'Content-Type: application/sdp' ] : []),
	'Content-Length: ' + length(body ?? ''), '', body ?? '' ]);
let HOLD = replace(PBX_OFFER, 'a=sendrecv', 'a=sendonly');

// the PBX holds: its re-INVITE becomes ours on the IMS side
core.on_packet(reinv('INVITE', 5, 'z9hG4bK-h1', HOLD), PBX);
eq([ last().status, hd.lc.did ], [ 100, [ 'reoffer INVITE' ] ], 'hold: the PBX re-INVITE -> 100, a re-INVITE on the IMS side');
let built = hd.lc.re.build(4711, 9, null);
ok(index(built, 'a=sendonly') >= 0 && index(built, 'c=IN IP6 ' + UE) >= 0 && match(built, /o=wwand-ims 4711 9 /) != null,
	'hold: the IMS offer: sendonly, our IMS address, the leg\'s session and version');
core.on_packet(reinv('INVITE', 5, 'z9hG4bK-h1', HOLD), PBX);
eq([ last().status, length(hd.lc.did) ], [ 100, 1 ], 'hold: the PBX re-INVITE again -> the 100 again, nothing new');
hd.lc.re.cb({ status: 200, reason: 'OK', body: IMS_ANSWER + 'a=recvonly\r\n' });
eq([ last().status, index(last().body, 'a=recvonly') >= 0, index(last().body, 'c=IN IP4 192.168.203.245') >= 0 ],
	[ 200, true, true ], 'hold: the network\'s answer -> 200 to the PBX, recvonly, our LAN address');
ok(index(hrl.did, 'hold') >= 0 && core.current().held, 'hold: the relay and the status know');
let ht = timers[length(timers) - 1];
ht.fn();
eq(last().status, 200, 'hold: the 200 is resent until the ACK');
core.on_packet(ack_h(5), PBX);
ok(timers[length(timers) - 1].cancelled, 'hold: the ACK stops it');

// resume
core.on_packet(reinv('INVITE', 6, 'z9hG4bK-h2', PBX_OFFER), PBX);
hd.lc.re.cb({ status: 200, reason: 'OK', body: IMS_ANSWER });
eq([ last().status, index(last().body, 'a=sendrecv') >= 0, hrl.did[length(hrl.did) - 1] ], [ 200, true, 'resume' ],
	'resume: 200 sendrecv, the relay resumes');
core.on_packet(ack_h(6), PBX);

// the network refuses: its status goes to the PBX
core.on_packet(reinv('INVITE', 7, 'z9hG4bK-h3', HOLD), PBX);
hd.lc.re.cb({ status: 488, reason: 'Not Acceptable Here' });
eq(last().status, 488, 'reoffer refused by the network -> the same status to the PBX');
// while one runs, the other side's offer gets 491
core.on_packet(reinv('INVITE', 8, 'z9hG4bK-h4', HOLD), PBX);
let r491 = null;
ok(hd.lc.on_offer('INVITE', IMS_ANSWER, (st) => { r491 = st; }) && r491 == 491, 'glare: the network\'s offer meanwhile -> 491');
hd.lc.re.cb({ status: 200, reason: 'OK', body: IMS_ANSWER + 'a=recvonly\r\n' });
core.on_packet(ack_h(8), PBX);
// a refresh without SDP stays on its leg
core.on_packet(reinv('UPDATE', 9, 'z9hG4bK-h5', null), PBX);
eq([ last().status, length(filter(hd.lc.did, (d) => d == 'reoffer UPDATE')) ], [ 200, 0 ], 'PBX UPDATE without SDP: 200 here');
core.on_packet(reinv('INVITE', 10, 'z9hG4bK-h6', null), PBX);
ok(last().status == 200 && index(last().body, 'm=audio 40000') >= 0, 'offerless PBX re-INVITE: our offer in the 200');
core.on_packet(ack_h(10, PBX_OFFER), PBX);
eq([ hrl.did[length(hrl.did) - 1], core.current().held ], [ 'update ims 2a01:8f0:400:954::12:21870', true ],
	'offerless PBX re-INVITE: its ACK answer reaches the relay; the network side still holds, so the call does');
// from another address: refused
core.on_packet(reinv('INVITE', 11, 'z9hG4bK-h7', HOLD), { address: '10.0.248.99', port: 6060 });
eq(last().status, 403, 'a re-INVITE from another address than the call\'s: 403');

// the network holds: a re-INVITE to the PBX, its answer back
let nres = null;
ok(hd.lc.on_offer('INVITE', IMS_ANSWER + 'a=sendonly\r\n', (st, rs, build) => { nres = { st: st, build: build }; }),
	'network offer: taken');
let to_pbx = last();
eq([ to_pbx.method, to_pbx.uri, index(to_pbx.body, 'a=sendonly') >= 0, S.get(to_pbx, 'call-id') ],
	[ 'INVITE', 'sip:asterisk@10.0.248.22:6060', true, 'hold1@pbx' ], 'network hold: a re-INVITE to the PBX, sendonly');
core.on_packet(S.response(to_pbx, 200, 'OK', { headers: [ [ 'Contact', '<sip:asterisk@10.0.248.22:6070>' ],
	[ 'Content-Type', 'application/sdp' ] ] }, replace(PBX_OFFER, 'a=sendrecv', 'a=recvonly')), PBX);
eq([ last().method, last().uri, S.cseq(last()).seq, nres?.st ], [ 'ACK', 'sip:asterisk@10.0.248.22:6070', S.cseq(to_pbx).seq, 200 ],
	'network hold: the PBX 200 is ACKed at the target it names, the network gets 200');
let nb = nres.build(77, 3, null);
ok(index(nb, 'a=recvonly') >= 0 && index(nb, 'c=IN IP6 ' + UE) >= 0, 'network hold: its answer: recvonly, our IMS address');
let n_pa = length(sent);
core.on_packet(S.response(to_pbx, 200, 'OK', { headers: [ [ 'Content-Type', 'application/sdp' ] ] }, PBX_OFFER), PBX);
eq([ length(sent), last().method ], [ n_pa + 1, 'ACK' ], 'network hold: the PBX 200 again -> the ACK again');
// the PBX refuses the network's offer
ok(hd.lc.on_offer('INVITE', IMS_ANSWER, (st) => { nres = { st: st }; }), 'network offer: taken again');
core.on_packet(S.response(last(), 488, 'Not Acceptable Here', {}), PBX);
eq([ last().method, nres.st ], [ 'ACK', 488 ], 'network offer refused by the PBX: ACK, 488 to the network');
// an offerless one from the network: the PBX\'s SDP offered, the answer from its ACK
let oack = null;
hd.lc.on_offer('INVITE', null, (st, rs, build, on_ack) => { oack = { st: st, b: build(1, 2, null), on_ack: on_ack }; });
ok(oack.st == 200 && index(oack.b, 'c=IN IP6 ' + UE) >= 0, 'offerless network re-INVITE: the PBX\'s last SDP offered');
oack.on_ack(IMS_ANSWER);
eq(hrl.did[length(hrl.did) - 1], 'update ims 2a01:8f0:400:954::12:21870', 'offerless network re-INVITE: the ACK answer updates the relay');
core.on_packet(bye_of('hold1@pbx', htag), PBX);
eq(core.call(), null, 'the held call ends');


// ---- transfer (ECT): the PBX's REFER goes into the IMS dialog -----------------------------
let up_call = (cid) => {
	dial_out(PBX_OFFER, cid);
	let d = dials[length(dials) - 1];
	d.ev('answered', { status: 200, body: IMS_ANSWER });
	d.lc.state = 'confirmed';
	return { d: d, tag: S.param(S.get(last(), 'to'), 'tag'), cid: cid };
};
let refer = (call, cseq, refer_to, src) => CRLF([ 'REFER sip:wwand@192.168.203.245 SIP/2.0',
	'Via: SIP/2.0/UDP 10.0.248.22:6060;branch=z9hG4bK-rf' + cseq,
	'From: <sip:4952640@10.0.248.22>;tag=a1', 'To: <sip:+4915550123456@192.168.203.245>;tag=' + call.tag,
	'Call-ID: ' + call.cid, 'CSeq: ' + cseq + ' REFER', 'Contact: <sip:asterisk@10.0.248.22:6060>',
	'Refer-To: ' + refer_to, 'Referred-By: <sip:4952640@10.0.248.22>', 'Content-Length: 0', '', '' ]);

// blind
let ea = up_call('ect1@pbx');
core.on_packet(refer(ea, 5, '<sip:+4915550999999@192.168.203.245>'), PBX);
eq(ea.d.lc.did[0], 'refer <tel:+4915550999999>', 'ECT blind: a REFER to the tel URI in the IMS dialog');
let n_rf = length(sent);
core.on_packet(refer(ea, 5, '<sip:+4915550999999@192.168.203.245>'), PBX);
eq([ length(sent), length(ea.d.lc.did) ], [ n_rf, 1 ], 'ECT blind: the REFER again before the answer: nothing new');
ea.d.lc.rcb({ status: 202, reason: 'Accepted' });
eq(last().status, 202, 'ECT blind: the network\'s 202 to the PBX');
core.on_packet(refer(ea, 5, '<sip:+4915550999999@192.168.203.245>'), PBX);
eq(last().status, 202, 'ECT blind: the REFER again after it: the 202 again');
ea.d.lc.on_notify({ event: 'refer', state: 'active;expires=60', type: 'message/sipfrag;version=2.0', body: 'SIP/2.0 180 Ringing\r\n' });
let nt = last();
eq([ nt.method, S.get(nt, 'event'), S.get(nt, 'subscription-state'), nt.body, S.get(nt, 'call-id') ],
	[ 'NOTIFY', 'refer', 'active;expires=60', 'SIP/2.0 180 Ringing\r\n', 'ect1@pbx' ], 'ECT: the network\'s NOTIFY to the PBX');
let nt_t = timers[length(timers) - 1];
core.on_packet(S.response(nt, 200, 'OK', {}), PBX);
ok(nt_t.cancelled, 'ECT: the PBX\'s 200 stops resending the NOTIFY');
// not E.164
core.on_packet(refer(ea, 6, '<sip:015550999999@192.168.203.245>'), PBX);
eq(last().status, 484, 'ECT: a national target -> 484');
core.on_packet(bye_of('ect1@pbx', ea.tag), PBX);

// consultative: REFER on call A, Replaces naming call B -> B's IMS dialog
let ca = up_call('ect2@pbx');
let cb_ = up_call('ect3@pbx');
core.on_packet(refer(ca, 7, '<sip:+4915550123456@192.168.203.245?Replaces=ect3%40pbx%3Bto-tag%3D' + cb_.tag + '%3Bfrom-tag%3Da1>'), PBX);
eq(ca.d.lc.did[0], sprintf('refer <tel:+491555000077%d?Replaces=ims%d%%40net%%3Bto-tag%%3Drt%d%%3Bfrom-tag%%3Dlt%d>',
	cb_.d.lc.n, cb_.d.lc.n, cb_.d.lc.n, cb_.d.lc.n), 'ECT consultative: Replaces names the other call\'s IMS dialog');
core.on_packet(refer(ca, 8, '<sip:x@y?Replaces=nope%40pbx%3Bto-tag%3Dq%3Bfrom-tag%3Dr>'), PBX);
eq(last().status, 491, 'ECT: a second REFER while one runs -> 491');
ca.d.lc.rcb({ status: 403, reason: 'Forbidden' });
eq(last().status, 403, 'ECT: an operator without ECT -> its 403 to the PBX');
core.on_packet(refer(ca, 9, '<sip:x@y?Replaces=nope%40pbx%3Bto-tag%3Dq%3Bfrom-tag%3Dr>'), PBX);
eq(last().status, 481, 'ECT: Replaces naming no call of ours -> 481');
core.on_packet(bye_of('ect2@pbx', ca.tag), PBX);
core.on_packet(bye_of('ect3@pbx', cb_.tag), PBX);
eq(core.call(), null, 'ECT: no call left');


// ---- EVS: the phone offers it, the network answers it: relayed, keepalive as EVS ------------
dial_out(replace(replace(PBX_OFFER, 'RTP/AVP 96 97 8 101', 'RTP/AVP 110 96 97 8 101'),
	'a=rtpmap:96 AMR-WB/16000', 'a=rtpmap:110 EVS/16000\r\na=rtpmap:96 AMR-WB/16000'), 'evs1@pbx');
let ed = dials[length(dials) - 1];
ok(index(ed.opts.offer(null, 3), 'a=rtpmap:110 EVS/16000') >= 0, 'EVS: the PBX\'s EVS goes to the network');
ed.ev('answered', { status: 200, body: replace(replace(IMS_ANSWER, 'RTP/AVP 96 101', 'RTP/AVP 110 101'),
	'a=rtpmap:96 AMR-WB/16000', 'a=rtpmap:110 EVS/16000') });
eq(relays[length(relays) - 1].did[0], 'connect lan 10.0.248.22:12000 ims 2a01:8f0:400:954::12:21870 pt 110',
	'EVS: the relay keeps alive on the EVS payload type');
eq(core.current().codec, 'EVS', 'EVS: the call\'s codec');
core.on_packet(bye_of('evs1@pbx', S.param(S.get(last(), 'to'), 'tag')), PBX);


// ---- DTMF in SIP INFO from the PBX: to the relay as RFC 4733 ----------------------------------
let dt = up_call('dtmf1@pbx');
let drl = relays[length(relays) - 1];
eq([ drl.far.ims_dtmf_pt, drl.far.ims_dtmf_rate ], [ 101, 8000 ], 'DTMF: the IMS side\'s telephone-event goes to the relay');
let info = (cseq, ct, body) => CRLF([ 'INFO sip:wwand@192.168.203.245 SIP/2.0', 'Via: SIP/2.0/UDP 10.0.248.22:6060;branch=z9hG4bK-in' + cseq,
	'From: <sip:4952640@10.0.248.22>;tag=a1', 'To: <sip:+4915550123456@192.168.203.245>;tag=' + dt.tag,
	'Call-ID: dtmf1@pbx', 'CSeq: ' + cseq + ' INFO', ...(ct ? [ 'Content-Type: ' + ct ] : []),
	'Content-Length: ' + length(body ?? ''), '', body ?? '' ]);
core.on_packet(info(5, 'application/dtmf-relay', 'Signal=#\r\nDuration=250\r\n'), PBX);
eq([ last().status, drl.did[length(drl.did) - 1] ], [ 200, 'dtmf 11 250' ], 'DTMF: dtmf-relay # 250 ms -> event 11');
core.on_packet(info(6, 'application/dtmf', '7'), PBX);
eq(drl.did[length(drl.did) - 1], 'dtmf 7 160', 'DTMF: application/dtmf, the default duration');
core.on_packet(info(7, 'application/dtmf-relay', 'Signal=10\r\nDuration=10\r\n'), PBX);
eq(drl.did[length(drl.did) - 1], 'dtmf 10 40', 'DTMF: a numeric signal, the duration raised to 40 ms');
core.on_packet(info(8, null, null), PBX);
eq(last().status, 200, 'DTMF: an INFO without a body (keepalive): 200');
core.on_packet(info(9, 'application/media_control+xml', '<x/>'), PBX);
eq(last().status, 415, 'DTMF: another INFO body: 415');
drl.dtmf_ok = false;
core.on_packet(info(10, 'application/dtmf', '1'), PBX);
eq(last().status, 488, 'DTMF: no telephone-event on the IMS side: 488');
core.on_packet(bye_of('dtmf1@pbx', dt.tag), PBX);


// ---- video (ViLTE) ------------------------------------------------------------------------------
let PBX_AV = replace(PBX_OFFER, 'a=sendrecv\r\n', 'a=sendrecv\r\nm=video 12002 RTP/AVPF 98\r\na=rtpmap:98 H264/90000\r\n' +
	'a=fmtp:98 profile-level-id=42e01f\r\na=rtcp-fb:98 nack pli\r\na=sendrecv\r\n');
dial_out(PBX_AV, 'vid0@pbx');
let vd0 = dials[length(dials) - 1];
ok(index(vd0.opts.offer(null, 3), 'm=video 0 ') >= 0 && index(relays[length(relays) - 1].did, 'video') < 0,
	'video off: the PBX\'s video goes to the network refused, no video stream');
vd0.ev('ended', { status: 487, reason: 'cancelled' });
line_video = true;
dial_out(PBX_AV, 'vid1@pbx');
let vd = dials[length(dials) - 1];
let vrl = relays[length(relays) - 1];
ok(index(vd.opts.offer(null, 3), 'm=video 40102 RTP/AVPF 98') >= 0 && vd.opts.ims_vport == 40102 && vrl.did[0] == 'video',
	'video on: a video stream, the IMS offer carries video on its IMS port');
let IMS_AV = IMS_ANSWER + 'm=video 21872 RTP/AVPF 98\r\na=rtpmap:98 H264/90000\r\na=rtcp-fb:98 nack pli\r\na=sendrecv\r\n';
vd.ev('answered', { status: 200, body: IMS_AV });
ok(index(last().body, 'm=video 40002 RTP/AVPF 98') >= 0, 'video: the PBX gets the video answer on its LAN video port');
eq([ vrl.far.lan_v, vrl.far.ims_v ], [ { address: '10.0.248.22', port: 12002 }, { address: '2a01:8f0:400:954::12', port: 21872 } ],
	'video: the relay gets both video far ends');
eq(core.current().video, true, 'video: the status says so');
core.on_packet(bye_of('vid1@pbx', S.param(S.get(last(), 'to'), 'tag')), PBX);
line_video = false;

// ---- incoming: IMS -> PBX ---------------------------------------------------------------

let NET_OFFER = CRLF([ 'v=0', 'o=- 1 1 IN IP6 2a01:8f0:400:954::16', 's=-', 'c=IN IP6 2a01:8f0:400:954::16', 't=0 0',
	'm=audio 16546 RTP/AVP 126 104 96', 'a=rtpmap:126 EVS/16000', 'a=rtpmap:104 AMR-WB/16000/1',
	'a=fmtp:104 mode-change-capability=2; max-red=0', 'a=rtpmap:96 telephone-event/16000', '' ]);
let OUR_IMS_ANSWER = CALL.sdp_answer(NET_OFFER, UE, 40100, 5, null, 5);

let incoming = (accept_ok) => {
	let events = null;
	let lc = fake_lc({ answer: OUR_IMS_ANSWER, offer: NET_OFFER, accept_ok: accept_ok });
	let m = env.relay.alloc();
	core.on_line_incoming({ call: lc, media: m, number: '+491622000000', called: '+4915550000001', set: (ev) => { events = ev; } });
	return { lc: lc, m: m, ev: (n, d) => events(n, d) };
};

sent = [];
let i1 = incoming(true);
let inv = last();
eq([ inv.method, inv.uri ], [ 'INVITE', 'sip:asterisk@10.0.248.22:6060' ], 'in: INVITE to the PBX contact');
ok(index(inv.body, 'c=IN IP4 192.168.203.245') >= 0 && index(inv.body, 'm=audio 40000 RTP/AVP 104 96') >= 0 &&
	index(inv.body, 'a=fmtp:104 mode-change-capability=2; max-red=0') >= 0 && index(inv.body, 'EVS') < 0,
	'in: PBX offer = the codec our UE answered the network with, pt and fmtp kept');
ok(index(S.get(inv, 'from'), '+491622000000') >= 0, 'in: the caller number in From');
eq(S.get(inv, 'to'), '<sip:+4915550000001@192.168.203.245>', 'in: the called number in To, for the PBX to route on');

let pbx_resp = (status, body) => S.response(inv, status, status == 200 ? 'OK' : 'x',
	{ to_tag: 'pb1', headers: [ [ 'Contact', '<sip:asterisk@10.0.248.22:6060>' ], [ 'Content-Type', 'application/sdp' ] ] }, body ?? '');
let PBX_ANSWER = CRLF([ 'v=0', 'o=- 2 2 IN IP4 10.0.248.22', 's=Asterisk', 'c=IN IP4 10.0.248.22', 't=0 0',
	'm=audio 13000 RTP/AVP 104 96', 'a=rtpmap:104 AMR-WB/16000', 'a=rtpmap:96 telephone-event/16000', '' ]);
core.on_packet(pbx_resp(180), PBX);
core.on_packet(pbx_resp(200, PBX_ANSWER), PBX);
eq(last().method, 'ACK', 'in: the PBX 200 is ACKed');
eq([ i1.lc.did, i1.m.did ], [ [ 'accept' ], [ 'connect lan 10.0.248.22:13000 ims 2a01:8f0:400:954::16:16546 pt 104' ] ],
	'in: PBX answer -> the UE accepts, the relay connects PBX and the network media');
i1.ev('ended', { reason: 'remote' });
eq([ last().method, i1.m.did[1] ], [ 'BYE', 'stop' ], 'in: the network hangs up -> BYE to the PBX, relay stop');

// the PBX answers before the preconditions let the UE alert: accept on 'incoming'
let i2 = incoming(false);
inv = last();
core.on_packet(pbx_resp(200, PBX_ANSWER), PBX);
eq(i2.lc.did, [ 'accept' ], 'in: accept refused while preconditions run');
i2.ev('incoming', {});
eq(i2.lc.did, [ 'accept', 'accept' ], 'in: accepted again once the UE alerts');
i2.ev('ended', { reason: 'remote' });

// the PBX declines
let i3 = incoming(true);
inv = last();
core.on_packet(pbx_resp(486), PBX);
eq(i3.lc.did, [ 'reject 486' ], 'in: PBX 486 -> the UE rejects with 486');

// the network cancels while the PBX rings
let i4 = incoming(true);
inv = last();
core.on_packet(pbx_resp(180), PBX);
i4.ev('ended', { reason: 'cancelled' });
eq(last().method, 'CANCEL', 'in: the network cancels -> CANCEL to the PBX');
let cancel4 = last();
core.on_packet(pbx_resp(487), PBX);
eq([ last().method, S.get(last(), 'cseq'), S.get(last(), 'via') == S.get(cancel4, 'via') ], [ 'ACK', '1 ACK', true ],
	'in: the PBX\'s 487 after the CANCEL is ACKed on the INVITE\'s branch');
let n4 = length(sent);
core.on_packet(pbx_resp(487), PBX);
eq([ length(sent), last().method ], [ n4 + 1, 'ACK' ], 'in: a repeated 487 is ACKed again');
// the PBX answered while the CANCEL was on its way: ACK and BYE at once
let i4b = incoming(true);
inv = last();
i4b.ev('ended', { reason: 'cancelled' });
core.on_packet(pbx_resp(200, PBX_ANSWER), PBX);
eq(map(slice(sent, -2), (x) => x.msg.method), [ 'ACK', 'BYE' ], 'in: a 200 crossing the CANCEL -> ACK, then BYE');
// a call that was up and is over: the PBX's repeated 200 (our ACK lost) is ACKed again, no BYE
let i4c = incoming(true);
inv = last();
core.on_packet(pbx_resp(200, PBX_ANSWER), PBX);
i4c.ev('ended', { reason: 'remote' });
eq(last().method, 'BYE', 'in: the network hangs up -> BYE to the PBX');
let n4c = length(sent);
core.on_packet(pbx_resp(200, PBX_ANSWER), PBX);
eq([ length(sent), last().method ], [ n4c + 1, 'ACK' ], 'in: a repeated 200 after the end -> ACK only');

// a second call while one runs: offered to the PBX as well (call waiting is
// the phone's to signal); a third: busy, sipd bridges no more than two
clock = 1010;
let i5 = incoming(true);
let inv5 = last();
let i6 = incoming(true);
eq([ i6.lc.did, last().method, S.get(last(), 'call-id') != S.get(inv5, 'call-id') ], [ [], 'INVITE', true ],
	'in: a second incoming call while one runs -> its own INVITE to the PBX');
let i6b = incoming(true);
eq(i6b.lc.did, [ 'reject 486' ], 'in: a third one -> 486');
eq(length(core.calls()), 2, 'calls: both are listed');
let cur = core.current();
eq([ cur.dir, cur.number, cur.extension, cur.state, cur.start, cur.backend ],
	[ 'in', '+491622000000', 'asterisk', 'calling', 1010, 'ue' ], 'current: the ringing incoming call');
clock = 1040;
i5.ev('ended', { reason: 'remote' });
i6.ev('ended', { reason: 'remote' });
eq(core.current(), null, 'current: none after they ended');

// ---- the call history (ubus calls) ------------------------------------------------------
let h = core.history();
eq(length(h), 10, 'history: the last 10 calls');
eq([ h[0].dir, h[0].result, h[0].reason, h[0].start, h[0].end, h[0].answered ],
	[ 'in', 'missed', 'IMS side ended (remote)', 1010, 1040, null ], 'history: newest first, unanswered = missed');
eq([ h[2].result, h[2].reason, h[2].extension ], [ 'missed', 'busy', 'asterisk' ], 'history: the busy reject is in it');
eq([ h[4].result, h[5].result ], [ 'missed', 'missed' ], 'history: calls the network cancelled are missed');
eq([ h[6].result, h[6].reason ], [ 'declined', 'phone 486' ], 'history: the PBX 486 = declined');
let ans = filter(h, (r) => r.result == 'answered');
ok(length(ans) >= 1 && ans[0].codec == 'AMR-WB' && ans[0].backend == 'ue' && ans[0].answered != null,
	'history: an answered call with its codec');
let hist_saved = null;
env.history_changed = (x) => { hist_saved = x; };
let i7 = incoming(true);
i7.ev('ended', { reason: 'cancelled' });
eq([ length(hist_saved), hist_saved[0].result ], [ 10, 'missed' ], 'history: handed to history_changed, still 10');
let c2 = CORE.create(env);
eq(c2.restore_history([ { start: 1, result: 'answered' }, 'junk', { result: 'no start' } ]), 1,
	'restore_history: only well-formed records');
eq([ c2.restore_history({ start: 1 }), c2.restore_history(null), c2.history() ], [ 0, 0, [] ],
	'restore_history: not a list -> empty');
eq(c2.extensions(), { asterisk: { registered: false } }, 'extensions: a fresh core knows the user, not registered');
// no phone: the UE asks before it answers, and the call is turned away
eq(c2.line_admit({ number: '+491622000000' }), { status: 480, reason: 'Temporarily Unavailable' },
	'line_admit: no phone registered -> 480');
eq([ c2.history()[0].result, c2.history()[0].reason ], [ 'missed', 'no phone registered' ],
	'line_admit: recorded as a missed call');
eq(core.line_admit({ number: '+491622000000' }), null, 'line_admit: a registered phone and room -> null');
let ex = core.extensions().asterisk;
eq([ ex.registered, ex.address, ex.port, ex.transport ], [ true, '10.0.248.22', 6060, 'UDP' ],
	'extensions: the registered PBX');

// registrations survive a restart: persisted on change, restored if not expired
let persisted = null;
env.bindings_changed = (b) => { persisted = json(sprintf('%J', b)); };
core.on_packet(register(null, 9), PBX);
chal = S.get(last(), 'www-authenticate');
core.on_packet(register(authorize(chal, 'REGISTER', 'sip:192.168.203.245', 'asterisk', 'secret'), 10), PBX);
ok(persisted?.asterisk?.contact == 'sip:asterisk@10.0.248.22:6060', 'restart: the binding is handed out to be saved');
let core2 = CORE.create(env);
eq(core2.restore(persisted), 1, 'restart: the saved binding comes back');
eq(core2.restore({ asterisk: { ...persisted.asterisk, expires: clock - 1 } }), 1, 'restart: an expired one is not taken (the old one stays)');
let core3 = CORE.create(env);
eq(core3.restore({ asterisk: { ...persisted.asterisk, expires: clock - 1 }, nobody: persisted.asterisk }), 0,
	'restart: expired and unknown users are dropped');

// ---- CLIR detection: a withheld caller number -> opts.privacy ----------------------
let inv_clir = (auth, cseq, cid, from, extra) => CRLF([
	'INVITE sip:+4915550123456@192.168.203.245 SIP/2.0',
	'Via: SIP/2.0/UDP 10.0.248.22:6060;branch=z9hG4bK-c' + cseq,
	'From: ' + from, 'To: <sip:+4915550123456@192.168.203.245>',
	...(extra ?? []),
	'Call-ID: ' + cid, 'CSeq: ' + cseq + ' INVITE', 'Contact: <sip:asterisk@10.0.248.22:6060>',
	...(auth ? [ 'Proxy-Authorization: ' + auth ] : []), 'Content-Type: application/sdp',
	'Content-Length: ' + length(PBX_OFFER), '', PBX_OFFER ]);
let clir_dial = (cid, from, extra) => {
	core.on_packet(inv_clir(null, 1, cid, from, extra), PBX);
	let pc = S.get(last(), 'proxy-authenticate');
	core.on_packet(inv_clir(authorize(pc, 'INVITE', 'sip:+4915550123456@192.168.203.245', 'asterisk', 'secret'),
		2, cid, from, extra), PBX);
	let d = dials[length(dials) - 1];
	d.ev('ended', { status: 486, phrase: 'Busy Here', reason: 'rejected' });   // free the call
	return d;
};
eq(clir_dial('clir1@pbx', '<sip:4952640@10.0.248.22>;tag=a1', [ 'Privacy: id' ]).opts.privacy, true,
	'CLIR: Privacy: id from the PBX -> opts.privacy');
eq(clir_dial('clir2@pbx', '"Anonymous" <sip:anonymous@anonymous.invalid>;tag=a2').opts.privacy, true,
	'CLIR: an anonymous From -> opts.privacy');
eq(clir_dial('clir3@pbx', '<sip:4952640@10.0.248.22>;tag=a3', [ 'Privacy: none' ]).opts.privacy, false,
	'no CLIR: Privacy: none and a normal From -> no privacy');

// ---- the relay's watchdog: a call whose media died ------------------------------------
let wd_call = (cid) => {
	dial_out(PBX_OFFER, cid);
	let d = dials[length(dials) - 1];
	d.ev('answered', { status: 200, body: IMS_ANSWER });
	return { d: d, m: relays[length(relays) - 1] };
};
let wd = wd_call('wd1@pbx');
ok(type(wd.m.dead) == 'function', 'media: the watchdog is armed when the call is up');
let n_sent = length(sent);
wd.m.dead('ims', 'rtp');
eq([ sent[n_sent]?.msg?.method, length(sent) - n_sent ], [ 'BYE', 1 ], 'media dead: one BYE to the PBX');
eq(wd.d.lc.did, [ 'hangup' ], 'media dead: the IMS side is hung up');
eq(wd.m.did[length(wd.m.did) - 1], 'stop', 'media dead: the relay is stopped');
wd.m.dead('lan', 'rtp');
eq(length(sent) - n_sent, 1, 'media dead: a late report for an ended call does nothing');
// the line is free again
let wd2 = wd_call('wd2@pbx');
eq(last().status, 200, 'media dead: the next call goes through');
wd2.d.ev('ended', { reason: 'bye' });

// ---- a diverted call: a landline forwarded to this number ---------------------------
// History-Info as an IMS network sends it (TS 24.604): the landline, then the
// mobile number as the new target with cause 302 (unconditional)
let HI = [ '<sip:+495215550100@ims.example.net;user=phone>;index=1',
	'<sip:+4915550000001@ims.example.net;user=phone;cause=302>;index=1.1;mp=1' ];
let dv_events = null;
let dv_lc = fake_lc({ answer: OUR_IMS_ANSWER, offer: NET_OFFER, accept_ok: true });
core.on_line_incoming({ call: dv_lc, media: env.relay.alloc(), number: '+491622000000', called: '+4915550000001',
	history: [ join(', ', HI) ], diversion: [], set: (ev) => { dv_events = ev; } });
inv = last();
eq(S.all(inv, 'history-info'), HI, 'diverted: History-Info passed on as the network sent it');
eq(S.get(inv, 'diversion'), '<sip:+495215550100@192.168.203.245>;reason=unconditional;counter=1',
	'diverted: a Diversion with the forwarding number and the reason');
dv_events('ended', { reason: 'cancelled' });

// the network's own Diversion is preferred
core.on_line_incoming({ call: fake_lc({ answer: OUR_IMS_ANSWER, offer: NET_OFFER, accept_ok: true }), media: env.relay.alloc(),
	number: '+491622000000', called: '+4915550000001', history: [ join(', ', HI) ],
	diversion: [ '<tel:+495215550100>;reason=user-busy' ], set: (ev) => { dv_events = ev; } });
eq(S.get(last(), 'diversion'), '<tel:+495215550100>;reason=user-busy', 'diverted: the network\'s Diversion as it came');
dv_events('ended', { reason: 'cancelled' });

// not diverted: neither header
core.on_line_incoming({ call: fake_lc({ answer: OUR_IMS_ANSWER, offer: NET_OFFER, accept_ok: true }), media: env.relay.alloc(),
	number: '+491622000000', called: '+4915550000001', set: (ev) => { dv_events = ev; } });
ok(S.get(last(), 'diversion') == null && S.get(last(), 'history-info') == null, 'not diverted: no Diversion, no History-Info');
dv_events('ended', { reason: 'cancelled' });

// ---- video, incoming: the UE answered video, the phone refuses it -> taken off the network side
{
	line_video = true;
	let vev = null;
	let NET_AV = NET_OFFER + 'm=video 16548 RTP/AVPF 98\r\na=rtpmap:98 H264/90000\r\na=sendrecv\r\n';
	let our_av = CALL.sdp_answer(NET_AV, UE, 40100, 5, null, 5, null, 40102);
	let vlc = fake_lc({ answer: our_av, offer: NET_AV, accept_ok: true });
	let vm = env.relay.alloc();
	env.relay.video(vm);
	core.on_line_incoming({ call: vlc, media: vm, number: '+491622000000', called: '+4915550000001', set: (ev) => { vev = ev; } });
	let vinv = last();
	ok(index(vinv.body, 'm=video 40002 RTP/AVPF 98') >= 0, 'video in: the PBX is offered the video on its LAN port');
	let PBX_NOVID = PBX_ANSWER + 'm=video 0 RTP/AVPF 98\r\n';
	core.on_packet(S.response(vinv, 200, 'OK', { to_tag: 'pv1', headers: [ [ 'Contact', '<sip:asterisk@10.0.248.22:6060>' ],
		[ 'Content-Type', 'application/sdp' ] ] }, PBX_NOVID), PBX);
	vlc.state = 'confirmed';
	vev('answered', { status: 200 });
	eq(vlc.did[length(vlc.did) - 1], 'reoffer INVITE', 'video in: the phone refused it -> a re-INVITE to the network');
	ok(index(vlc.re.build(9, 10, null), 'm=video 0 ') >= 0, 'video in: ... with the video refused');
	vev('ended', { reason: 'remote' });
	line_video = false;
}

done();
