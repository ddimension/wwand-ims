// Host tests for sipd/relay.uc with stand-in sockets, uloop and clock: the
// packets move 1:1 between the sides, and the watchdog reports a side whose
// media stopped.
'use strict';

import { eq, ok, done } from './lib/check.uc';
import * as RELAY from 'sipd_relay';

let LAN = '192.0.2.1', IMS = '2001:db8::5';
let PHONE = { address: '192.0.2.50', port: 30000 }, MGW = { address: '2001:db8:ff::20', port: 21000 };

function world()
{
	let w = { now: 0, timers: [], socks: [], logs: [] };
	w.socket = {
		AF_INET: 2, AF_INET6: 10, SOCK_DGRAM: 2, SOL_SOCKET: 1, SO_BINDTODEVICE: 25,
		IPPROTO_IP: 0, IPPROTO_IPV6: 41, IP_FREEBIND: 15, IPV6_FREEBIND: 78,
		create: (fam, kind) => {
			let s = { fam: fam, q: [], out: [], closed: false, opts: [] };
			s.setopt = (l, o, v) => { push(s.opts, [ l, o, v ]); return true; };
			// as the kernel does: a port in use is refused (EADDRINUSE)
			s.bind = (a) => {
				for (let o in w.socks)
					if (o !== s && !o.closed && o.addr?.address == a.address && o.addr?.port == a.port)
						return false;
				s.addr = a;
				return true;
			};
			s.close = () => { s.closed = true; };
			s.send = (data, flags, dst) => { push(s.out, { data: data, dst: dst }); return true; };
			s.recvmsg = () => shift(s.q);
			push(w.socks, s);
			return s;
		},
	};
	w.uloop = {
		ULOOP_READ: 1,
		handle: (sk, fn) => { sk.fn = fn; return { delete: () => { sk.fn = null; } }; },
		timer: (ms, fn) => {
			let t = { at: w.now + ms, fn: fn, dead: false };
			push(w.timers, t);
			return { cancel: () => { t.dead = true; } };
		},
	};
	// time passes in steps of 100 ms, the timers due run at each
	w.advance = (ms) => {
		for (let end = w.now + ms; w.now < end; ) {
			w.now += 100;
			for (let t in w.timers)
				if (!t.dead && t.at <= w.now) {
					t.dead = true;
					t.fn();
				}
			w.timers = filter(w.timers, (t) => !t.dead);
		}
	};
	// a packet arrives on a socket
	w.rx = (sk, from, data) => {
		push(sk.q, { data: data ?? 'rtp', address: from });
		sk.fn?.();
	};
	return w;
}

function call(w, opts)
{
	let r = RELAY.create({ socket: w.socket, uloop: w.uloop, lan_ip: LAN, ims_ip: () => IMS, vrf: 'ims',
		now: () => w.now, log: (l, m) => push(w.logs, m), ...(opts ?? {}) });
	let m = r.alloc();
	r.connect(m, { lan: PHONE, ims: MGW });
	return { r: r, m: m, dead: [] };
}

let phone_rtcp = { address: PHONE.address, port: PHONE.port + 1 };
let mgw_rtcp = { address: MGW.address, port: MGW.port + 1 };

// ---- packets ------------------------------------------------------------------------

let w = world();
let c = call(w);
eq([ c.m.lan_port, c.m.ims_port ], [ 40000, 40000 ], 'alloc: the first even port on each side');
eq(c.m.ims.rtp.opts[0], [ 1, 25, 'ims' ], 'the IMS leg is bound to the VRF');
w.rx(c.m.lan.rtp, PHONE, 'up1');
eq(c.m.ims.rtp.out, [ { data: 'up1', dst: MGW } ], 'LAN -> IMS, unchanged, to the SDP\'s far end');
w.rx(c.m.ims.rtp, MGW, 'down1');
eq(c.m.lan.rtp.out, [ { data: 'down1', dst: PHONE } ], 'IMS -> LAN');
w.rx(c.m.ims.rtcp, mgw_rtcp, 'rr');
eq(c.m.lan.rtcp.out, [ { data: 'rr', dst: phone_rtcp } ], 'RTCP on port + 1');
eq(c.r.stats(c.m), { up: 1, down: 2, ka: 0 }, 'counted');

// ---- the watchdog ---------------------------------------------------------------------

// both sides talk, then the IMS side stops
c.r.watch(c.m, (side, kind) => push(c.dead, [ side, kind, w.now ]));
for (let i = 0; i < 100; i++) {
	w.advance(1000);
	w.rx(c.m.lan.rtp, PHONE);
	w.rx(c.m.ims.rtp, MGW);
}
eq(c.dead, [], 'media on both sides for 100 s: nothing');
for (let i = 0; i < 29; i++) {
	w.advance(1000);
	w.rx(c.m.lan.rtp, PHONE);
}
eq(c.dead, [], 'the IMS side silent for 29 s: not yet');
w.advance(1000);
eq(c.dead, [ [ 'ims', 'rtp', 130000 ] ], 'the IMS side silent for 30 s: reported');
w.advance(120000);
eq(length(c.dead), 1, 'reported once');
ok(length(filter(w.logs, (l) => index(l, 'no RTP from the IMS side for 30 s') >= 0)) == 1, 'and logged');

// the LAN side never sends after the call is up: counted from the arming
w = world();
c = call(w);
w.advance(50000);
c.r.watch(c.m, (side, kind) => push(c.dead, [ side, kind, w.now ]));
for (let i = 0; i < 29; i++) {
	w.advance(1000);
	w.rx(c.m.ims.rtp, MGW);
}
eq(c.dead, [], 'armed 50 s after connect: the time before does not count');
w.advance(1000);
eq(c.dead, [ [ 'lan', 'rtp', 80000 ] ], 'the LAN side silent for 30 s after the arming');

// RTCP does not keep a side alive for the RTP limit, and has its own (off by default)
w = world();
c = call(w, { rtp_timeout: 10, rtcp_timeout: () => 5 });
c.r.watch(c.m, (side, kind) => push(c.dead, [ side, kind, w.now ]));
for (let i = 0; i < 4; i++) {
	w.advance(1000);
	for (let x in [ [ c.m.lan.rtp, PHONE ], [ c.m.ims.rtp, MGW ], [ c.m.lan.rtcp, phone_rtcp ], [ c.m.ims.rtcp, mgw_rtcp ] ])
		w.rx(x[0], x[1]);
}
for (let i = 0; i < 5; i++) {
	w.advance(1000);
	for (let x in [ [ c.m.lan.rtp, PHONE ], [ c.m.ims.rtp, MGW ], [ c.m.lan.rtcp, phone_rtcp ] ])
		w.rx(x[0], x[1]);
}
eq(c.dead, [ [ 'ims', 'rtcp', 9000 ] ], 'rtcp_timeout: the IMS side\'s RTCP stopped, its RTP did not help');

w = world();
c = call(w, { rtp_timeout: 10 });
c.r.watch(c.m, (side, kind) => push(c.dead, [ side, kind, w.now ]));
for (let i = 0; i < 10; i++) {
	w.advance(1000);
	w.rx(c.m.lan.rtp, PHONE);
	w.rx(c.m.ims.rtcp, mgw_rtcp);
}
eq(c.dead, [ [ 'ims', 'rtp', 10000 ] ], 'rtp_timeout: RTCP alone is not media');

// off, and stopped
w = world();
c = call(w, { rtp_timeout: 0 });
c.r.watch(c.m, (side, kind) => push(c.dead, [ side, kind ]));
w.advance(300000);
eq([ c.dead, length(w.timers) ], [ [], 0 ], 'rtp_timeout 0: no watchdog at all');

w = world();
c = call(w);
c.r.watch(c.m, (side, kind) => push(c.dead, [ side, kind ]));
w.advance(10000);
c.r.stop(c.m);
w.advance(60000);
eq(c.dead, [], 'a stopped call is not reported');
ok(c.m.lan.rtp.closed && c.m.ims.rtcp.closed, 'stop closes the sockets');

// ---- hold ---------------------------------------------------------------------------------

// held: silence on either side is what the SDP asked for; resumed: counted from then
w = world();
c = call(w, { rtp_timeout: 10 });
c.r.watch(c.m, (side, kind) => push(c.dead, [ side, kind, w.now ]));
w.advance(2000);
c.r.hold(c.m, true);
w.advance(60000);
eq(c.dead, [], 'held: 60 s without RTP from either side is not a dead call');
c.r.hold(c.m, false);
w.advance(9000);
eq(c.dead, [], 'resumed: the silence counts from the resume');
w.advance(1000);
eq(c.dead, [ [ 'lan', 'rtp', 72000 ] ], 'resumed: and is reported after the limit');

// the keepalive: until the LAN side sends, and again into its gaps while held
w = world();
let r = RELAY.create({ socket: w.socket, uloop: w.uloop, lan_ip: LAN, ims_ip: () => IMS, vrf: 'ims', now: () => w.now, log: () => null });
let m = r.alloc();
r.connect(m, { lan: PHONE, ims: MGW, ims_pt: 96, ims_rate: 16000 });
w.advance(200);
let ka0 = r.stats(m).ka;
ok(ka0 > 0 && ord(m.ims.rtp.out[0].data, 1) == 96, 'keepalive: NO_DATA frames on the AMR payload type before the LAN side sends');
w.rx(m.lan.rtp, PHONE, 'v1');
w.advance(1000);
let ka1 = r.stats(m).ka;
ok(ka1 <= ka0 + 1, 'keepalive: stops once the LAN side sends');
r.hold(m, true);
w.advance(1000);
ok(r.stats(m).ka > ka1, 'keepalive: back while held and the LAN side is quiet');
r.update(m, { ims_pt: 104, ims_rate: 16000 });
w.advance(200);
eq(ord(m.ims.rtp.out[length(m.ims.rtp.out) - 1].data, 1), 104, 'keepalive: a later SDP\'s payload type is used');
r.hold(m, false);
let ka2 = r.stats(m).ka;
w.advance(1000);
ok(r.stats(m).ka <= ka2 + 1, 'keepalive: stops again on the resume');
r.stop(m);

// EVS: the keepalive is one header-full ToC byte, NO_DATA (0x0f)
w = world();
r = RELAY.create({ socket: w.socket, uloop: w.uloop, lan_ip: LAN, ims_ip: () => IMS, vrf: 'ims', now: () => w.now, log: () => null });
m = r.alloc();
r.connect(m, { lan: PHONE, ims: MGW, ims_pt: 126, ims_rate: 16000, ims_evs: true });
w.advance(100);
let kp = m.ims.rtp.out[0].data;
eq([ length(kp), ord(kp, 1), ord(kp, 12) ], [ 13, 126, 0x0f ], 'keepalive EVS: RTP header + one ToC byte NO_DATA on pt 126');
r.stop(m);

// ---- DTMF from SIP INFO: RFC 4733 events inside the phone's stream ------------------------
let rtp = (seq, ts, pt) => chr(0x80, pt ?? 96, (seq >> 8) & 255, seq & 255, (ts >> 24) & 255, (ts >> 16) & 255,
	(ts >> 8) & 255, ts & 255, 1, 2, 3, 4) + 'voice';
let seq_of = (d) => (ord(d, 2) << 8) | ord(d, 3);
w = world();
r = RELAY.create({ socket: w.socket, uloop: w.uloop, lan_ip: LAN, ims_ip: () => IMS, vrf: 'ims', now: () => w.now, log: () => null });
m = r.alloc();
eq(r.dtmf(m, 5, 100), false, 'dtmf: nothing before a telephone-event is known');
r.connect(m, { lan: PHONE, ims: MGW, ims_pt: 96, ims_rate: 16000, ims_dtmf_pt: 100, ims_dtmf_rate: 16000 });
w.rx(m.lan.rtp, PHONE, rtp(1000, 160000));
m.ims.rtp.out = [];
ok(r.dtmf(m, 11, 100), 'dtmf: # accepted');
r.dtmf(m, 1, 60);
w.rx(m.lan.rtp, PHONE, rtp(1001, 160320));
w.advance(1000);
w.rx(m.lan.rtp, PHONE, rtp(1002, 160000 + 60 * 320));
let ev = filter(m.ims.rtp.out, (x) => (ord(x.data, 1) & 0x7f) == 100);
let vo = filter(m.ims.rtp.out, (x) => (ord(x.data, 1) & 0x7f) == 96);
eq([ ord(ev[0].data, 1) & 0x80, ord(ev[0].data, 12), seq_of(ev[0].data), substr(ev[0].data, 8, 4) ],
	[ 0x80, 11, 1001, chr(1, 2, 3, 4) ], 'dtmf: the first event packet: marker, event 11, next seq, the phone\'s SSRC');
let ends11 = filter(ev, (x) => ord(x.data, 12) == 11 && (ord(x.data, 13) & 0x80));
eq([ length(ends11), (ord(ends11[0].data, 14) << 8) | ord(ends11[0].data, 15) ], [ 3, 1600 ],
	'dtmf: the end three times, duration 100 ms at 16 kHz');
ok(length(filter(ev, (x) => ord(x.data, 12) == 1)) > 0, 'dtmf: the second digit followed the first');
eq([ length(vo), seq_of(vo[0].data), (ord(vo[0].data, 4) << 24 | ord(vo[0].data, 5) << 16 | ord(vo[0].data, 6) << 8 | ord(vo[0].data, 7)) ],
	[ 1, seq_of(ev[length(ev) - 1].data) + 1, 160000 + 60 * 320 ],
	'dtmf: the phone\'s audio during the events is dropped; after them it follows the last event\'s number');
let all_seq = map(m.ims.rtp.out, (x) => seq_of(x.data));
w.rx(m.lan.rtp, PHONE, rtp(1003, 160000 + 61 * 320));
let after = seq_of(m.ims.rtp.out[length(m.ims.rtp.out) - 1].data);
eq(after, all_seq[length(all_seq) - 1] + 1, 'dtmf: the phone\'s next packet continues the numbering gaplessly');
r.stop(m);

// ---- video: a second stream, 1:1, connected with the audio or later ------------------------
w = world();
r = RELAY.create({ socket: w.socket, uloop: w.uloop, lan_ip: LAN, ims_ip: () => IMS, vrf: 'ims', now: () => w.now, log: () => null });
m = r.alloc();
ok(r.video(m) && m.lan_vport == 40002 && m.ims_vport == 40002, 'video: the next port pair on both sides');
let VPH = { address: PHONE.address, port: 30002 }, VMG = { address: MGW.address, port: 21002 };
r.connect(m, { lan: PHONE, ims: MGW, lan_v: VPH, ims_v: VMG });
w.rx(m.vlan.rtp, VPH, 'frame');
w.rx(m.vims.rtcp, { address: VMG.address, port: VMG.port + 1 }, 'pli');
eq([ m.vims.rtp.out, m.vlan.rtcp.out ], [ [ { data: 'frame', dst: VMG } ], [ { data: 'pli', dst: { address: PHONE.address, port: 30003 } } ] ],
	'video: RTP up, RTCP feedback down, unchanged');
eq([ r.stats(m).vup, r.stats(m).vdown ], [ 1, 1 ], 'video: counted apart from the audio');
r.stop(m);
ok(m.vlan.rtp.closed && m.vims.rtcp.closed, 'video: stop closes its sockets too');

// G.711: 20 ms of silence as keepalive; G.722: none (no constant silence code)
w = world();
r = RELAY.create({ socket: w.socket, uloop: w.uloop, lan_ip: LAN, ims_ip: () => IMS, vrf: 'ims', now: () => w.now, log: () => null });
m = r.alloc();
r.connect(m, { lan: PHONE, ims: MGW, ims_pt: 8, ims_rate: 8000, ims_codec: 'PCMA' });
w.advance(100);
kp = m.ims.rtp.out[0].data;
eq([ length(kp), ord(kp, 1), ord(kp, 12), ord(kp, 171) ], [ 172, 8, 0xd5, 0xd5 ], 'keepalive PCMA: 160 bytes of A-law silence');
r.stop(m);
m = r.alloc();
r.connect(m, { lan: PHONE, ims: MGW, ims_pt: 9, ims_rate: 8000, ims_codec: 'G722' });
w.advance(200);
eq(length(m.ims.rtp.out), 0, 'keepalive G.722: none');
r.stop(m);
// a codec relayed without being known (every one is): no keepalive, a frame
// in the wrong format would be noise at the far end
m = r.alloc();
r.connect(m, { lan: PHONE, ims: MGW, ims_pt: 111, ims_rate: 48000, ims_codec: 'OPUS' });
w.advance(200);
eq(length(m.ims.rtp.out), 0, 'keepalive for a codec it does not know: none');
r.stop(m);

done();
