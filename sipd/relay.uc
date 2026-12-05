// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>
// The RTP relay between the LAN phone (or PBX) and the IMS PDN: one socket
// on each side per call, packets moved 1:1. The codecs are the same on both
// legs (the SDP is relayed with its payload types, ue/call.uc sdp_relay),
// so nothing is decoded or rewritten. RTCP (port + 1) goes the same way.
//
// The far ends are taken from the SDP and then learnt from the first
// packet that arrives (symmetric RTP: a NAT or a PBX that sends from
// another port wins). Until the LAN side sends, the IMS side gets an
// AMR(-WB) NO_DATA frame every 20 ms: without uplink RTP the network drops
// the media after ~13 s (research/rg650e-245/NOTES.md, 2026-11-14).
//
// A call whose media dies must not stay up until some SIP event ends it:
// watch(m, cb) arms a watchdog once the call is established. cb(side, kind)
// is called once when a side ('lan' or 'ims') sent no RTP for rtp_timeout
// seconds (default 30; 0: off), or, with rtcp_timeout set (default 0: off,
// not every phone and network sends RTCP), no RTCP for that long. The
// caller ends the call. Comfort noise keeps a muted side alive (SID frames).
//
//   let r = RELAY.create({ socket, uloop, lan_ip, ims_ip (or a function), vrf (or a function), log, base, span,
//                          rtp_timeout, rtcp_timeout (seconds, or functions), now (ms, tests) })
//   let m = r.alloc()           -> { id, lan_port, ims_port } or null
//   r.connect(m, { lan: { address, port }, ims: { address, port }, ims_pt })
//   r.update(m, far)            a later SDP's far ends
//   r.watch(m, cb)              cb(side, 'rtp' | 'rtcp') when the media died
//   r.hold(m, on)               held (no watchdog, keepalive into LAN gaps) or resumed
//   r.dtmf(m, ev, dur_ms)       one DTMF digit as RFC 4733 events into the IMS side
//   r.video(m)                  a video stream too (m.lan_vport, m.ims_vport); far.lan_v / far.ims_v
//   r.stop(m)

'use strict';

export function create(o)
{
	let socket = o.socket, uloop = o.uloop;
	let log = o.log ?? (() => null);
	let base = o.base ?? 40000, span = o.span ?? 200;
	let next_id = 0;
	let all = {};
	let now = o.now ?? (() => { let c = clock(true); return c[0] * 1000 + int(c[1] / 1000000); });
	let secs = (v, dflt) => {
		let x = (type(v) == 'function') ? v() : v;
		return (x != null) ? +x : dflt;
	};

	let open = (fam, addr, port, vrf) => {
		let s = socket.create(fam, socket.SOCK_DGRAM);
		if (!s)
			return null;
		if (vrf && !s.setopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, vrf)) {
			s.close();
			return null;
		}
		// IP_FREEBIND: the IMS leg binds to the cellular /32 even before the
		// kernel sees it as local (see line_ue.uc / the l3mdev hotplug), and
		// over VoWiFi to the tunnel's address in its VRF with no device bound
		// (line_ue does the same); without it every incoming call over VoWiFi
		// got 503, the relay had no ports (HW 2026-11-21). Harmless on the LAN.
		s.setopt(fam == socket.AF_INET6 ? socket.IPPROTO_IPV6 : socket.IPPROTO_IP,
			fam == socket.AF_INET6 ? socket.IPV6_FREEBIND : socket.IP_FREEBIND, 1);
		if (!s.bind({ address: addr, port: port })) {
			s.close();
			return null;
		}
		return s;
	};

	let fam_of = (a) => index(a, ':') >= 0 ? socket.AF_INET6 : socket.AF_INET;

	// an even port with its odd neighbour free on both sides
	let alloc_pair = (addr, vrf, start) => {
		for (let p = start; p < base + span; p += 2) {
			let a = open(fam_of(addr), addr, p, vrf);
			if (!a)
				continue;
			let b = open(fam_of(addr), addr, p + 1, vrf);
			if (b)
				return { port: p, rtp: a, rtcp: b };
			a.close();
		}
		return null;
	};

	let close_pair = (pr) => {
		pr?.rtp?.close();
		pr?.rtcp?.close();
	};

	let self = {};

	self.alloc = function() {
		let lan = alloc_pair(o.lan_ip, null, base);
		if (!lan)
			return null;
		let ims_ip = (type(o.ims_ip) == 'function') ? o.ims_ip() : o.ims_ip;
		// the IMS side's VRF: the IMS PDN's, or (VoWiFi) the tunnel's, which
		// a function gives as it is now
		let vrf = (type(o.vrf) == 'function') ? o.vrf() : o.vrf;
		let ims = ims_ip ? alloc_pair(ims_ip, vrf, base) : null;
		if (!ims) {
			close_pair(lan);
			return null;
		}
		let m = { id: ++next_id, lan: lan, ims: ims, lan_port: lan.port, ims_port: ims.port,
		          handles: [], peer: {}, heard: {}, n: { up: 0, down: 0, ka: 0 } };
		all[sprintf('%d', m.id)] = m;
		return m;
	};

	let rd16 = (d, i) => (ord(d, i) << 8) | ord(d, i + 1);
	let rd32 = (d, i) => (rd16(d, i) << 16) | rd16(d, i + 2);
	let put16 = (v) => chr((v >> 8) & 255, v & 255);
	let put32 = (v) => put16((v >> 16) & 0xffff) + put16(v & 0xffff);

	// The phone's RTP toward the IMS side, as it passes: its SSRC, sequence
	// number and timestamp are noted, so DTMF events can be put INTO that
	// stream (dtmf() below). An inserted event shifts the sequence numbers of
	// what follows by its packet count, and the phone's own packets during an
	// event are dropped (RFC 4733 2.5.1.2: the event replaces the audio of
	// its time); `off` is the net shift. A receiver sees one gapless stream,
	// which a second SSRC or a jump in the numbers would not give it.
	let uplink = (m, d) => {
		if (length(d) < 12 || (ord(d, 0) & 0xc0) != 0x80)
			return d;
		let u = m.up ??= { off: 0 };
		u.ssrc = substr(d, 8, 4);
		u.seq = rd16(d, 2);
		u.ts = rd32(d, 4);
		u.at = now();
		if (m.dtmf_busy) {
			u.off--;
			return null;
		}
		if (!u.off)
			return d;
		return substr(d, 0, 2) + put16((u.seq + u.off) & 0xffff) + substr(d, 4);
	};

	// one direction: what arrives on `from` goes out of `to` to peer[key]
	let pipe = (m, from, to, key, count, on_first) => {
		let h = uloop.handle(from, () => {
			let p = from.recvmsg(2048, null, 0);
			if (!p)
				return;
			let back = { ims: 'lan', lan: 'ims', ims_v: 'lan_v', lan_v: 'ims_v' }[key];
			m.heard[back + count.suffix] = now();
			// symmetric RTP: the side we receive from is where we send to
			if (p.address)
				m.peer[back + count.suffix] = p.address;
			let dst = m.peer[key + count.suffix];
			let data = (count.dir == 'up' && count.suffix == '') ? uplink(m, p.data) : p.data;
			if (data != null && dst && to.send(data, 0, dst))
				m.n[count.dir]++;
			on_first?.();
		}, uloop.ULOOP_READ);
		push(m.handles, h);
	};

	// the keepalive payload for the codec in use. G.711 has no NO_DATA, so
	// 20 ms of silence (the A-law and mu-law codes of zero, 0xd5 and 0xff,
	// ITU-T G.711 tables 1a/2a). G.722 has neither a NO_DATA nor a constant
	// silence code (its ADPCM bands adapt), so none: such a call gets no
	// keepalive, and a network that drops silent media may drop a held one.
	let g711_silence = (b) => {
		let s = '';
		for (let i = 0; i < 160; i++)
			s += chr(b);
		return s;
	};
	const PCMA_SIL = g711_silence(0xd5), PCMU_SIL = g711_silence(0xff);
	// Every codec is relayed, and one not named here gets no keepalive
	// either: a frame in the wrong format would be noise at the far end. No
	// codec name at all (a caller that gives only the payload type) is AMR.
	let ka_frame = (m) => {
		switch (m.ka_codec) {
		case 'PCMA': return PCMA_SIL;
		case 'PCMU': return PCMU_SIL;
		case null:
		case 'AMR':
		case 'AMR-WB':
		case 'EVS':
			return m.ka_evs ? chr(0x0f) : m.ka_octet ? chr(0xf0, 0x7c) : chr(0xf7, 0xc0);
		}
		return null;
	};

	// NO_DATA keepalive towards the IMS side: until the LAN side sends, and
	// while the call is held and the LAN side is quiet (a phone that holds
	// often sends nothing, and without uplink RTP the network drops the
	// media after ~13 s, research/rg650e-245/NOTES.md, 2026-11-14).
	// CMR 15, TOC F=0 FT=15 Q=1 (RFC 4867 4.3, AMR and AMR-WB alike). Its
	// own SSRC: the network sees a second source, not a broken sequence.
	let keepalive = (m) => {
		if (m.ka || m.ka_pt == null || m.stopped || ka_frame(m) == null)
			return;
		m.ka_seq ??= 0;
		m.ka_ts ??= 0;
		let ssrc = chr(0x57, 0x57, 0x49, 0x4d), tick;
		tick = () => {
			m.ka = null;
			if (m.stopped)
				return;
			if (m.lan_heard && !m.held) {
				if (m.n.ka && !m.ka_told) {
					m.ka_told = true;
					log('info', sprintf('relay %d: %d keepalive frames before the LAN side sent', m.id, m.n.ka));
				}
				return;
			}
			// held: only into a gap of the LAN side's own RTP
			if (!m.lan_heard || now() - (m.heard.lan ?? 0) > 100) {
				let step = m.ka_rate == 8000 ? 160 : 320;
				let hdr = chr(0x80, m.ka_pt & 0x7f, (m.ka_seq >> 8) & 255, m.ka_seq & 255,
					(m.ka_ts >> 24) & 255, (m.ka_ts >> 16) & 255, (m.ka_ts >> 8) & 255, m.ka_ts & 255) + ssrc;
				m.ka_seq = (m.ka_seq + 1) & 0xffff;
				m.ka_ts = (m.ka_ts + step) & 0xffffffff;
				// bandwidth-efficient: CMR 15, F=0 FT=15 Q=1 in 10 bits; octet-aligned
				// (fmtp octet-align=1): a CMR byte, then a TOC byte (RFC 4867 4.4).
				// EVS: one header-full ToC byte, H=0 F=0 EVS-primary, bit-rate index
				// 15 = NO_DATA (TS 26.445 A.2.2); 1 byte is no compact-format size,
				// so it cannot be read as one (Wireshark packet-evs.c, master,
				// read 2026-12-03: evs_bit_rate_mode_0_values, the compact size table)
				let frame = ka_frame(m);
				if (m.peer.ims && m.ims.rtp.send(hdr + frame, 0, m.peer.ims))
					m.n.ka++;
			}
			m.ka = uloop.timer(20, tick);
		};
		tick();
	};

	// a second pair of ports on each side for a video stream (ViLTE), once
	// per call; packets move 1:1 like the audio, no keepalive, no watchdog
	// (a video stream may pause on purpose). false when no ports are free.
	self.video = function(m) {
		if (!m || m.stopped)
			return false;
		if (m.vlan)
			return true;
		let lan = alloc_pair(o.lan_ip, null, base);
		if (!lan)
			return false;
		let ims_ip = (type(o.ims_ip) == 'function') ? o.ims_ip() : o.ims_ip;
		let vrf = (type(o.vrf) == 'function') ? o.vrf() : o.vrf;
		let ims = ims_ip ? alloc_pair(ims_ip, vrf, base) : null;
		if (!ims) {
			close_pair(lan);
			return false;
		}
		m.vlan = lan;
		m.vims = ims;
		m.lan_vport = lan.port;
		m.ims_vport = ims.port;
		m.n.vup = 0;
		m.n.vdown = 0;
		if (m.connected)
			video_pipes(m);
		return true;
	};

	let video_pipes = (m) => {
		if (m.vpiped || !m.vlan)
			return;
		m.vpiped = true;
		pipe(m, m.vlan.rtp, m.vims.rtp, 'ims_v', { dir: 'vup', suffix: '' });
		pipe(m, m.vims.rtp, m.vlan.rtp, 'lan_v', { dir: 'vdown', suffix: '' });
		pipe(m, m.vlan.rtcp, m.vims.rtcp, 'ims_v', { dir: 'vup', suffix: '_rtcp' });
		pipe(m, m.vims.rtcp, m.vlan.rtcp, 'lan_v', { dir: 'vdown', suffix: '_rtcp' });
	};

	let set_video_far = (m, far) => {
		for (let side in [ 'lan_v', 'ims_v' ])
			if (far[side] && (far[side].address != m.peer[side]?.address || far[side].port != m.peer[side]?.port)) {
				m.peer[side] = far[side];
				m.peer[side + '_rtcp'] = { address: far[side].address, port: far[side].port + 1 };
			}
	};

	self.connect = function(m, far) {
		if (!m || m.connected)
			return;
		m.connected = true;
		m.peer.lan = far.lan;
		m.peer.ims = far.ims;
		m.peer.lan_rtcp = far.lan ? { address: far.lan.address, port: far.lan.port + 1 } : null;
		m.peer.ims_rtcp = far.ims ? { address: far.ims.address, port: far.ims.port + 1 } : null;

		pipe(m, m.lan.rtp, m.ims.rtp, 'ims', { dir: 'up', suffix: '' }, () => { m.lan_heard = true; });
		pipe(m, m.ims.rtp, m.lan.rtp, 'lan', { dir: 'down', suffix: '' });
		pipe(m, m.lan.rtcp, m.ims.rtcp, 'ims', { dir: 'up', suffix: '_rtcp' });
		pipe(m, m.ims.rtcp, m.lan.rtcp, 'lan', { dir: 'down', suffix: '_rtcp' });

		set_video_far(m, far);
		video_pipes(m);
		m.ka_pt = far.ims_pt;
		m.ka_rate = far.ims_rate;
		m.ka_octet = far.ims_octet;
		m.ka_evs = far.ims_evs;
		m.ka_codec = far.ims_codec;
		m.dtmf_pt = far.ims_dtmf_pt;
		m.dtmf_rate = far.ims_dtmf_rate;
		keepalive(m);
		log('info', sprintf('relay %d: LAN %s:%d <-> IMS %s:%d', m.id,
			far.lan?.address ?? '?', far.lan?.port ?? 0, far.ims?.address ?? '?', far.ims?.port ?? 0));
	};

	// a later SDP names other far ends: send there from now on (what arrives
	// from a side still overrides it, symmetric RTP)
	self.update = function(m, far) {
		if (!m || m.stopped)
			return;
		if (far.ims_pt != null) {
			m.ka_pt = far.ims_pt;
			m.ka_rate = far.ims_rate;
			m.ka_octet = far.ims_octet;
			m.ka_evs = far.ims_evs;
			m.ka_codec = far.ims_codec;
		}
		set_video_far(m, far);
		if (far.ims_dtmf_pt != null) {
			m.dtmf_pt = far.ims_dtmf_pt;
			m.dtmf_rate = far.ims_dtmf_rate;
		}
		for (let side in [ 'lan', 'ims' ])
			if (far[side] && (far[side].address != m.peer[side]?.address || far[side].port != m.peer[side]?.port)) {
				m.peer[side] = far[side];
				m.peer[side + '_rtcp'] = { address: far[side].address, port: far[side].port + 1 };
				log('info', sprintf('relay %d: %s far end now %s:%d', m.id, side, far[side].address, far[side].port));
			}
	};

	// One DTMF digit toward the IMS side as RFC 4733 events (ev 0-15: 0-9,
	// * = 10, # = 11, A-D = 12-15), for a phone that signals DTMF in SIP
	// INFO: IMS carries DTMF only this way (TS 26.114 6.2.3). On the payload
	// type and clock of the telephone-event the IMS side negotiated
	// (far.ims_dtmf_pt / ims_dtmf_rate at connect or update), inside the
	// phone's stream (uplink above): one packet per 20 ms with the duration
	// so far, the first with the marker bit, the end three times (RFC 4733
	// 2.5.1.4). A digit while one runs waits its turn. false when no
	// telephone-event was negotiated on the IMS side.
	let dtmf_run;
	dtmf_run = (m, ev, dur_ms) => {
		let rate = m.dtmf_rate ?? 8000;
		let u = m.up;
		let ssrc = u?.ssrc ?? chr(0x57, 0x57, 0x49, 0x4d);
		let seq = u ? (u.seq + u.off + 1) & 0xffff : (m.ka_seq ?? 0);
		let ts = u ? (u.ts + int((now() - u.at) * rate / 1000)) & 0xffffffff : (m.ka_ts ?? 0);
		let step = int(rate / 50), total = max(int(dur_ms * rate / 1000), step);
		let dur = 0, first = true, ends = 0, tick;
		m.dtmf_busy = true;
		let pkt = (end) => {
			let hdr = chr(0x80, (first ? 0x80 : 0) | (m.dtmf_pt & 0x7f)) + put16(seq) + put32(ts) + ssrc;
			// event, E bit + volume 10 (-10 dBm0), duration in timestamp units
			let body = chr(ev & 0xff, (end ? 0x80 : 0) | 10) + put16(min(dur, 0xffff));
			first = false;
			if (m.peer.ims && m.ims.rtp.send(hdr + body, 0, m.peer.ims))
				m.n.dtmf = (m.n.dtmf ?? 0) + 1;
			seq = (seq + 1) & 0xffff;
			if (u)
				u.off++;
			else
				m.ka_seq = seq;
		};
		tick = () => {
			m.dtmf_t = null;
			if (m.stopped)
				return;
			dur = min(dur + step, total);
			if (dur < total) {
				pkt(false);
				m.dtmf_t = uloop.timer(20, tick);
				return;
			}
			pkt(true);
			if (++ends < 3) {
				m.dtmf_t = uloop.timer(20, tick);
				return;
			}
			m.dtmf_busy = false;
			if (!u)
				m.ka_ts = (ts + total) & 0xffffffff;
			let next = shift(m.dtmf_q ?? []);
			if (next)
				dtmf_run(m, next[0], next[1]);
		};
		tick();
	};

	self.dtmf = function(m, ev, dur_ms) {
		if (!m || m.stopped || m.dtmf_pt == null || !m.peer.ims)
			return false;
		if (m.dtmf_busy) {
			push(m.dtmf_q ??= [], [ ev, dur_ms ]);
			return true;
		}
		dtmf_run(m, ev, dur_ms);
		return true;
	};

	// the call is held (either side's SDP is not sendrecv) or resumed. While
	// held, silence is what the SDP asked for: the watchdog does not count
	// it, and the IMS side gets keepalive frames into the LAN side's gaps.
	self.hold = function(m, on) {
		if (!m || m.stopped || !!m.held == !!on)
			return;
		m.held = !!on;
		log('info', sprintf('relay %d: %s', m.id, on ? 'held' : 'resumed'));
		if (on)
			keepalive(m);
		else {
			// the silence the watchdog measures starts now, not before the hold
			let t = now();
			for (let k in [ 'lan', 'ims', 'lan_rtcp', 'ims_rtcp' ])
				m.heard[k] = max(m.heard[k] ?? 0, t);
		}
	};

	// the inactivity watchdog, from now on (the call is established)
	self.watch = function(m, cb) {
		if (!m || m.stopped || m.wd)
			return;
		let rtp = secs(o.rtp_timeout, 30) * 1000, rtcp = secs(o.rtcp_timeout, 0) * 1000;
		if (rtp <= 0 && rtcp <= 0)
			return;
		let t0 = now(), tick;
		// often enough to be within a second or a quarter of the shorter limit
		let every = min(1000, max(100, int(min(rtp > 0 ? rtp : rtcp, rtcp > 0 ? rtcp : rtp) / 4)));
		tick = () => {
			if (m.stopped)
				return;
			let t = now();
			if (m.held) {
				m.wd = uloop.timer(every, tick);
				return;
			}
			for (let side in [ 'lan', 'ims' ])
				for (let k in [ [ '', rtp, 'rtp' ], [ '_rtcp', rtcp, 'rtcp' ] ]) {
					// silence counts from the last packet, or from the arming
					let last = max(m.heard[side + k[0]] ?? 0, t0);
					if (k[1] > 0 && t - last >= k[1]) {
						m.wd = null;
						log('warn', sprintf('relay %d: no %s from the %s side for %d s', m.id,
							uc(k[2]), uc(side), int((t - last) / 1000)));
						return cb(side, k[2]);
					}
				}
			m.wd = uloop.timer(every, tick);
		};
		m.wd = uloop.timer(every, tick);
	};

	self.stop = function(m) {
		if (!m || m.stopped)
			return;
		m.stopped = true;
		m.ka?.cancel();
		m.wd?.cancel();
		m.dtmf_t?.cancel();
		for (let h in m.handles)
			h.delete();
		close_pair(m.lan);
		close_pair(m.ims);
		close_pair(m.vlan);
		close_pair(m.vims);
		delete all[sprintf('%d', m.id)];
		log('info', sprintf('relay %d: stopped; up %d, down %d packets', m.id, m.n.up, m.n.down));
	};

	self.stats = (m) => m?.n;

	return self;
};
