// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 André Valentin <avalentin@marcant.net>
// One outgoing IMS call on the UE side (RFC 3261 UAC, RFC 3262 PRACK, TS
// 24.229 5.1.2A / 5.1.3), inside the SAs of a registration (ue/reg.uc):
//
//   INVITE  U:port_c -> P:port_s, Via = our protected server port, Route =
//           the Service-Route (or the P-CSCF), Security-Verify as registered;
//   18x     early dialog; Require: 100rel -> PRACK (RAck);
//   2xx     ACK (end to end, new branch), confirmed; BYE ends it;
//   >= 300  ACK (hop by hop, the INVITE's branch), failed;
//   cancel  CANCEL once a provisional came (RFC 3261 9.1), then 487 -> ACK.
//
// Requests from the network (BYE, UPDATE, re-INVITE, OPTIONS, NOTIFY in the
// dialog) arrive P:port_c -> U:port_s. They are answered as the P-CSCF
// answers ours: to the port in its Via (its protected server port), from our
// client port, i.e. U:port_c -> P:port_s, the SA every request of ours uses.
// Vodafone DE (Nokia/ALU) sends its responses to our Via port the same way
// and drops ours when they come back on the U:port_s -> P:port_c pair:
// the OPTIONS / BYE were retransmitted as if never answered (HW, 2026-11-14).
// No preconditions yet (offered without; IR.92 lets the network do without).
// No sockets here, as in ue/reg.uc: send(buf, dst, port, src), timer(ms, fn).
// Emergency numbers are refused before anything is sent: this UE does not
// do emergency calls yet (TS 24.229 5.1.6 would need an emergency PDN and
// registration).

'use strict';

import * as fs from 'fs';

let SIP = require('sipd_sip');

const MMTEL_URN = 'urn:urn-7:3gpp-service.ims.icsi.mmtel';
const MMTEL = 'urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel';
const ALLOW = 'INVITE, ACK, CANCEL, BYE, UPDATE, PRACK, MESSAGE, OPTIONS, NOTIFY, REFER, INFO';

// dialled as is or national; the short codes and their +49 forms
const EMERGENCY = [ '112', '110', '911', '999', '000', '08', '118', '+49110', '+49112' ];

export function is_emergency(number)
{
	let n = replace(number ?? '', /[- \/().]/g, '');
	return index(EMERGENCY, n) >= 0 || match(n, /^(\+|00)[0-9]{1,3}11[02]$/) != null;
}

// an E.164 number as a tel URI (RFC 3966); anything else is refused
export function tel_uri(number)
{
	let n = replace(number ?? '', /[- \/().]/g, '');
	return match(n, /^\+[1-9][0-9]{4,14}$/) ? 'tel:' + n : null;
}

function hostport(addr, port)
{
	let h = index(addr, ':') >= 0 ? '[' + addr + ']' : addr;
	return port ? h + ':' + port : h;
}

function rnd_hex(n)
{
	let f = fs.open('/dev/urandom', 'r');
	let b = f ? f.read(n) : null;
	if (f)
		f.close();
	return hexenc(b ?? sprintf('%016x', time()));
}

// the offer: AMR-WB and AMR (bandwidth-efficient), DTMF for both clocks,
// as GSMA IR.92 2.4 wants them. Media is passed through 1:1 later, so the
// offer lists what the LAN side can take; for now only what the network does.
// ---- preconditions (RFC 3312, segmented, TS 24.229 6.1.2) -------------------
//
// qos = { local: bool, remote: bool, conf: bool }: whether our segment
// (local) and the peer's (remote) have their resources (the QCI 1 bearer),
// and whether we ask the peer to confirm when its segment is ready. Both
// desired strengths are mandatory sendrecv (the remote one optional in an
// offer, as 24.229 lets the answerer raise it).
export function qos_lines(qos, offer)
{
	let l = [
		sprintf('a=curr:qos local %s', qos.local ? 'sendrecv' : 'none'),
		sprintf('a=curr:qos remote %s', qos.remote ? 'sendrecv' : 'none'),
		'a=des:qos mandatory local sendrecv',
		sprintf('a=des:qos %s remote sendrecv', offer ? 'optional' : 'mandatory'),
	];
	if (qos.conf)
		push(l, 'a=conf:qos remote sendrecv');
	return l;
}

// the precondition state a peer SDP reports, from the peer's view: `local`
// is its own segment (our remote), `remote` its view of ours, `conf` whether
// it wants us to confirm ours. null when the SDP has no qos preconditions.
export function qos_parse(sdp)
{
	let r = { local: false, remote: false, conf: false, any: false };
	for (let l in split(replace(sdp ?? '', /\r/g, ''), '\n')) {
		let m = match(l, /^a=(curr|des|conf):qos (\S+ )?(local|remote) (none|send|recv|sendrecv)$/);
		if (!m)
			continue;
		r.any = true;
		if (m[1] == 'curr')
			r[m[3]] = (m[4] == 'sendrecv');
		else if (m[1] == 'conf' && m[3] == 'remote' && m[4] != 'none')
			r.conf = true;
	}
	return r.any ? r : null;
}

// ---- bandwidth (b=AS) ---------------------------------------------------------
//
// The network sizes the call's voice bearer (QCI 1, a guaranteed bit rate)
// from b=AS (TS 29.213 6.3, the P-CSCF's QoS mapping; from memory, not
// re-read 2026-12-05), so b=AS has to cover the codec at the highest rate
// its fmtp allows, with the IP, UDP and RTP headers of a 20 ms packet: 40
// bytes over IPv4, 60 over IPv6. A bearer sized below the stream polices
// the excess away. Checked against Vodafone DE's own offer (EVS up to 24.4,
// IPv6): b=AS:50, which is what this gives (research mt16.log, RG650E,
// 2026-11-14). A fixed 41 fits AMR-WB 23.85 over IPv4 only (49 over IPv6)
// and G.711 not at all (80 over IPv4, 88 over IPv6).

// the speech bits of a frame per mode (TS 26.101 / TS 26.201: the mode's
// bit rate times 20 ms)
const AMR_BITS = [ 95, 103, 118, 134, 148, 159, 204, 244 ];
const AMRWB_BITS = [ 132, 177, 253, 285, 317, 365, 397, 461, 477 ];

// the RTP payload of one 20 ms packet at the codec's highest allowed rate,
// in bytes: 0 for what carries no speech (telephone-event, CN), null for a
// codec of unknown size
let payload_bytes = (name, fmtp) => {
	let f = fmtp ?? '';
	// AMR and AMR-WB: the highest mode of mode-set (all without one), plus
	// the payload header, octet-aligned a CMR and a ToC byte, bandwidth-
	// efficient 4 + 6 bits ahead of the speech bits (RFC 4867 4.3, 4.4)
	let amr = (tbl) => {
		let top = -1;
		let ms = match(f, /mode-set\s*=\s*([0-9, ]+)/);
		for (let x in (ms ? split(ms[1], ',') : []))
			if (+trim(x) >= 0 && +trim(x) < length(tbl) && +trim(x) > top)
				top = +trim(x);
		let bits = tbl[top >= 0 ? top : length(tbl) - 1];
		return match(f, /octet-align\s*=\s*1/) ? 2 + int((bits + 7) / 8) : int((10 + bits + 7) / 8);
	};
	switch (uc(split(name ?? '', '/')[0])) {
	case 'AMR':
		return amr(AMR_BITS);
	case 'AMR-WB':
		return amr(AMRWB_BITS);
	case 'EVS': {
		// the top of br, br-send and br-recv (RFC-style ranges "5.9-24.4");
		// none of them allows every EVS rate, up to 128 kbit/s. Plus a CMR
		// and a ToC byte (header-full format, TS 26.445 A.2; from memory)
		let br = 0;
		for (let p in split(f, ';')) {
			let m = match(trim(p), /^br(-send|-recv)?\s*=\s*([0-9.]+)(-([0-9.]+))?$/);
			if (m && +(m[4] ?? m[2]) > br)
				br = +(m[4] ?? m[2]);
		}
		return 2 + int(((br || 128) * 20 + 7) / 8);
	}
	case 'PCMA':
	case 'PCMU':
	case 'G722':
		return 160;     // 8 bits at 8000 a second (G.722: 4 + 4 bits at 16000)
	case 'G729':
		return 20;
	case 'GSM':
		return 33;
	case 'TELEPHONE-EVENT':
	case 'CN':
		return 0;
	}
	return null;
};

// b=AS in kbit/s for the payload types `pts` of an audio section on a leg
// whose address is `addr`: the largest of them. A codec of unknown size
// takes `fallback` (the b=AS its sender stated) when that is larger; null
// when nothing at all is known, and the caller states no b=AS.
let audio_as = (pts, rtpmap, fmtp, addr, fallback) => {
	let hdr = index(addr, ':') >= 0 ? 60 : 40;
	let top = null, unknown = false;
	for (let p in pts) {
		let b = payload_bytes(rtpmap[p], fmtp[p]);
		if (b == null)
			unknown = true;
		else if (b > 0) {
			// bytes * 8 bits * 50 packets a second, in kbit/s, rounded up
			let k = int(((b + hdr) * 400 + 999) / 1000);
			if (top == null || k > top)
				top = k;
		}
	}
	return (unknown && fallback != null && (top == null || fallback > top)) ? fallback : top;
};

// the b=AS a section states, else the session's; null without one
let sect_as = (sec, head) => {
	for (let l in [ ...sec.lines, ...head ]) {
		let m = match(l, /^b=AS:([0-9]+)/);
		if (m)
			return +m[1];
	}
	return null;
};

export function sdp_offer(addr, port, session, qos, version)
{
	let fam = index(addr, ':') >= 0 ? 'IP6' : 'IP4';
	let as = sprintf('b=AS:%d', audio_as([ '97', '98' ], { '97': 'AMR-WB/16000/1', '98': 'AMR/8000/1' }, {}, addr));
	let s = [
		'v=0',
		sprintf('o=wwand-ims %d %d IN %s %s', session, version ?? session, fam, addr),
		's=-',
		sprintf('c=IN %s %s', fam, addr),
		as,
		't=0 0',
		sprintf('m=audio %d RTP/AVP 97 98 100 101', port),
		as,
		'a=rtpmap:97 AMR-WB/16000/1',
		'a=fmtp:97 mode-change-capability=2;max-red=0',
		'a=rtpmap:98 AMR/8000/1',
		'a=fmtp:98 mode-change-capability=2;max-red=0',
		'a=rtpmap:100 telephone-event/16000',
		'a=fmtp:100 0-15',
		'a=rtpmap:101 telephone-event/8000',
		'a=fmtp:101 0-15',
		'a=ptime:20',
		'a=maxptime:240',
		'a=sendrecv',
	];
	if (qos)
		push(s, ...qos_lines(qos, true));
	return join('\r\n', s) + '\r\n';
}

// the speech codecs the UE may pass between the legs (the RTP is relayed
// 1:1, so only what the network speaks AND the phone or PBX takes): rtpmap
// name and the RTP clock they always run at. GSMA IR.92 requires AMR and
// AMR-WB of every VoLTE UE, EVS is optional (TS 26.114 5.2.1); G.722 and
// G.711 are no IMS mobile codecs, but a network's media gateway may take
// them (Vodafone DE offered G.722 and PCMA on an incoming call, RG650E,
// 2026-11-14), which spares a G.711 phone a transcoder. G.722 runs at an
// RTP clock of 8000 although it samples at 16 kHz (RFC 3551 4.5.2).
export const UE_CODECS = {
	'evs':    { re: /^EVS\/16000/i,    rate: 16000 },
	'amr-wb': { re: /^AMR-WB\/16000/i, rate: 16000 },
	'amr':    { re: /^AMR\/8000/i,     rate: 8000 },
	'g722':   { re: /^G722\/8000/i,    rate: 8000 },
	'pcma':   { re: /^PCMA\/8000/i,    rate: 8000 },
	'pcmu':   { re: /^PCMU\/8000/i,    rate: 8000 },
};
// what an audio section carries besides speech: an SDP of only these has
// no voice to relay
const NO_SPEECH = /^(telephone-event|CN)\//i;

// static payload types (RFC 3551 6) need no rtpmap line, and a G.711 phone
// often sends none: their names as if it had
const STATIC_PT = { '0': 'PCMU/8000', '3': 'GSM/8000', '8': 'PCMA/8000', '9': 'G722/8000',
                    '13': 'CN/8000', '18': 'G729/8000' };
const DEFAULT_PREFER = [ 'amr-wb', 'amr' ];

// the audio direction of an SDP: sendrecv | sendonly | recvonly | inactive.
// A media-level attribute wins over a session-level one (RFC 4566 6). The
// old hold, c=0.0.0.0 (RFC 2543; RFC 3264 8.4 still asks to understand
// it), says "do not send to me" and counts as sendonly, which is what the
// phones that use it mean (they play their own music on hold or nothing).
export function sdp_dir(sdp)
{
	let sess = null, media = null, in_audio = false, any_m = false, zero = false;
	for (let l in split(replace(sdp ?? '', /\r/g, ''), '\n')) {
		let m;
		if ((m = match(l, /^m=(\S+) /))) {
			in_audio = (m[1] == 'audio');
			any_m = true;
		}
		else if ((m = match(l, /^a=(sendrecv|sendonly|recvonly|inactive)\s*$/))) {
			if (in_audio)
				media = m[1];
			else if (!any_m)
				sess = m[1];
		}
		else if (match(l, /^c=IN IP4 0\.0\.0\.0\s*$/) && (!any_m || in_audio))
			zero = true;
	}
	let d = media ?? sess ?? 'sendrecv';
	return (zero && d == 'sendrecv') ? 'sendonly' : d;
}

// An SDP cut into its session part and its m-line sections, in order:
// { head: [ lines ], media: [ { kind, port, proto, fmts: [ pt ], lines: [ the
// section's lines after its m-line ], rtpmap: { pt: 'H264/90000' }, fmtp: { pt: '...' } } ] }
export function sdp_sections(sdp)
{
	let out = { head: [], media: [] }, cur = null;
	for (let l in split(replace(sdp ?? '', /\r/g, ''), '\n')) {
		if (!length(l))
			continue;
		let m = match(l, /^m=(\S+) ([0-9]+)(\/[0-9]+)? (\S+) ?(.*)$/);
		if (m) {
			cur = { kind: m[1], port: +m[2], proto: m[4], fmts: split(trim(m[5]), /\s+/), lines: [], rtpmap: {}, fmtp: {} };
			push(out.media, cur);
			continue;
		}
		if (!cur) {
			push(out.head, l);
			continue;
		}
		push(cur.lines, l);
		let a;
		if ((a = match(l, /^a=rtpmap:([0-9]+) (.+)$/)))
			cur.rtpmap[a[1]] = trim(a[2]);
		else if ((a = match(l, /^a=fmtp:([0-9]+) (.+)$/)))
			cur.fmtp[a[1]] = trim(a[2]);
	}
	for (let sec in out.media)
		for (let f in sec.fmts)
			if (sec.rtpmap[f] == null && STATIC_PT[f] != null)
				sec.rtpmap[f] = STATIC_PT[f];
	return out;
}

// the direction an answer gives to an offered one (RFC 3264 6.1): a
// sendonly offer is answered recvonly and the other way round
const ANSWER_DIR = { sendrecv: 'sendrecv', sendonly: 'recvonly', recvonly: 'sendonly', inactive: 'inactive' };

// the direction of one section, or of the session when it states none
let sect_dir = (sec, head) => {
	for (let l in sec.lines) {
		let m = match(l, /^a=(sendrecv|sendonly|recvonly|inactive)\s*$/);
		if (m)
			return m[1];
	}
	for (let l in head) {
		let m = match(l, /^a=(sendrecv|sendonly|recvonly|inactive)\s*$/);
		if (m)
			return m[1];
	}
	return 'sendrecv';
};

// a section this leg does not take: port 0 (RFC 3264 6/8.2). An answer must
// keep every m-line of the offer in its place, refused ones included, or
// the far end cannot tell which stream was refused.
let sect_refused = (sec) => sprintf('m=%s 0 %s %s', sec.kind, sec.proto, sec.fmts[0] ?? '0');

// Video (ViLTE, GSMA IR.94): H.264 and H.265 relayed 1:1 like the audio,
// payload types, fmtp (profile-level-id, sprop-parameter-sets), rtcp-fb
// (the PLI/FIR/NACK feedback IR.94 2.4.3 requires over RTP/AVPF) and
// imageattr kept, the transport profile as it came. Only one payload
// type in an answer (RFC 3264 6.1 allows more, but the relay does not
// rewrite payload types and a sender may pick any answered one). null when
// the section carries no H.264/H.265.
let video_block = (sec, head, vport, qos, answer, offer_side) => {
	let keep = filter(sec.fmts, (p) => match(sec.rtpmap[p] ?? '', /^(H264|H265)\//i));
	if (!length(keep))
		return null;
	if (answer)
		keep = [ keep[0] ];
	let s = [ sprintf('m=video %d %s %s', vport, sec.proto, join(' ', keep)) ];
	for (let l in sec.lines) {
		let a = match(l, /^a=(rtpmap|fmtp|rtcp-fb|imageattr|framesize):(\S+)/);
		if (match(l, /^(b=|a=framerate:)/))
			push(s, l);
		else if (a && (a[2] == '*' || index(keep, a[2]) >= 0))
			push(s, l);
	}
	let d = sect_dir(sec, head);
	push(s, 'a=' + (answer ? ANSWER_DIR[d] : d));
	if (qos)
		push(s, ...qos_lines(qos, offer_side));
	return s;
};

// the answer to a network offer: the first codec of `prefer` (UE_CODECS
// names, default AMR-WB then AMR: EVS only when the LAN side was declared
// to take it, sip_gateway list ue_codec) the offer carries, with the
// offer's payload type and fmtp (octet-align, mode-set, EVS br/bw stay as
// offered: the media is passed through, not re-encoded), plus its
// telephone-event of the same clock. Video with vport (the line takes
// video, ims_modem option video), else refused like every other m-line.
// null when none of the speech codecs is offered.
export function sdp_answer(offer, addr, port, session, qos, version, prefer, vport)
{
	let sx = sdp_sections(offer);
	let au = filter(sx.media, (x) => x.kind == 'audio' && match(x.proto, /^RTP\/AVP/))[0];
	let pts = au?.fmts ?? [], rtpmap = au?.rtpmap ?? {}, fmtp = au?.fmtp ?? {};
	let pick = (re) => filter(pts, (p) => match(rtpmap[p] ?? '', re))[0];
	let codec = null, rate = null;
	for (let n in (length(prefer ?? []) ? prefer : DEFAULT_PREFER)) {
		let k = UE_CODECS[lc(n)];
		codec = k ? pick(k.re) : null;
		if (codec != null) {
			rate = k.rate;
			break;
		}
	}
	if (codec == null)
		return null;
	let dtmf = pick(rate == 16000 ? /^telephone-event\/16000/i : /^telephone-event\/8000/i);

	let fam = index(addr, ':') >= 0 ? 'IP6' : 'IP4';
	let s = [
		'v=0',
		sprintf('o=wwand-ims %d %d IN %s %s', session, version ?? session, fam, addr),
		's=-',
		sprintf('c=IN %s %s', fam, addr),
		't=0 0',
	];
	for (let sec in sx.media) {
		if (sec === au) {
			push(s, sprintf('m=audio %d %s %s', port, au.proto, dtmf != null ? codec + ' ' + dtmf : codec),
				sprintf('b=AS:%d', audio_as([ codec ], rtpmap, fmtp, addr)), sprintf('a=rtpmap:%s %s', codec, rtpmap[codec]));
			if (fmtp[codec])
				push(s, sprintf('a=fmtp:%s %s', codec, fmtp[codec]));
			if (dtmf != null) {
				push(s, sprintf('a=rtpmap:%s %s', dtmf, rtpmap[dtmf]));
				push(s, sprintf('a=fmtp:%s 0-15', dtmf));
			}
			push(s, 'a=ptime:20', 'a=maxptime:240', 'a=' + ANSWER_DIR[sdp_dir(offer)]);
			if (qos)
				push(s, ...qos_lines(qos, false));
			continue;
		}
		let v = (sec.kind == 'video' && vport && sec.port) ? video_block(sec, sx.head, vport, qos, true, false) : null;
		if (v)
			push(s, ...v);
		else
			push(s, sect_refused(sec));
	}
	return join('\r\n', s) + '\r\n';
}

// The media of `src` (an SDP from the other leg of a B2BUA) for this leg:
// every audio payload type with its rtpmap and fmtp unchanged, so the RTP
// can be relayed 1:1 (no transcoding, no payload type rewrite); address and
// ports are ours. Nothing is filtered: the relay never reads the codec, and
// the far end picks only what it can take (RFC 3264 6), so a codec the
// other side does not know costs nothing, while one dropped here could
// have been the only one both ends share. b=AS is worked out for this leg
// (audio_as). With vport a video m-line goes across as well (video_block);
// without it, and for any other m-line, the section stays in its place
// refused (port 0), as an answer must keep them. null when src carries no
// audio payload type that is speech.
export function sdp_relay(src, addr, port, session, qos, version, vport)
{
	let sx = sdp_sections(src);
	let au = filter(sx.media, (x) => x.kind == 'audio' && match(x.proto, /^RTP\/AVP/))[0];
	let pts = au?.fmts ?? [], rtpmap = au?.rtpmap ?? {}, fmtp = au?.fmtp ?? {};
	// the direction goes across too: it is how a hold reaches the other leg
	// (RFC 3264 8.4). A fixed sendrecv here answered every hold with "keep
	// sending", and the held side's media watchdog then ended the call.
	let dir = sdp_dir(src);
	let keep = filter(pts, (p) => length(p) > 0);
	if (!length(filter(keep, (p) => !match(rtpmap[p] ?? '', NO_SPEECH))))
		return null;
	let as = audio_as(keep, rtpmap, fmtp, addr, sect_as(au, sx.head));

	let fam = index(addr, ':') >= 0 ? 'IP6' : 'IP4';
	let s = [
		'v=0',
		sprintf('o=wwand-ims %d %d IN %s %s', session, version ?? session, fam, addr),
		's=-',
		sprintf('c=IN %s %s', fam, addr),
		't=0 0',
	];
	for (let sec in sx.media) {
		if (sec === au) {
			// the transport profile as it came: an answer must keep the offer's
			// (RFC 3264 6), and RTP/AVPF is RTP/AVP with feedback on top
			push(s, sprintf('m=audio %d %s %s', port, au.proto, join(' ', keep)));
			if (as != null)
				push(s, sprintf('b=AS:%d', as));
			for (let p in keep) {
				if (rtpmap[p])
					push(s, sprintf('a=rtpmap:%s %s', p, rtpmap[p]));
				if (fmtp[p])
					push(s, sprintf('a=fmtp:%s %s', p, fmtp[p]));
			}
			push(s, 'a=ptime:20', 'a=maxptime:240', 'a=' + dir);
			if (qos)
				push(s, ...qos_lines(qos, true));
			continue;
		}
		let v = (sec.kind == 'video' && vport && sec.port) ? video_block(sec, sx.head, vport, qos, false, true) : null;
		if (v)
			push(s, ...v);
		else
			push(s, sect_refused(sec));
	}
	return join('\r\n', s) + '\r\n';
}

// the far end's RTP address of one kind of media in an SDP (audio by
// default): { address, port } or null; a refused stream (port 0) is null.
// A media-level c= line wins over the session's.
export function sdp_media(sdp, kind)
{
	let sx = sdp_sections(sdp);
	let sec = filter(sx.media, (x) => x.kind == (kind ?? 'audio'))[0];
	if (!sec || !sec.port)
		return null;
	let c = null;
	for (let l in [ ...sx.head, ...sec.lines ]) {
		let m = match(l, /^c=IN IP[46] (\S+)/);
		if (m)
			c = m[1];
	}
	return c ? { address: c, port: sec.port } : null;
}

// true when an SDP carries a video stream that is not refused
export function sdp_has_video(sdp)
{
	return length(filter(sdp_sections(sdp).media, (x) => x.kind == 'video' && x.port > 0)) > 0;
}

// o: { ue_addr, port_c, port_s, pcscf: { addr, port_s, port_c }, route: [ ... ],
//      impu, contact_user, imei_urn, pani, sec_verify, rtp_port, timer, send,
//      log, t1, user_agent, call_id, from_tag, preconditions, qos_wait, mt_mode,
//      alert_delay, codecs, video, video_port, admit }
//
// admit(msg) (optional): asked for an incoming INVITE before it is answered;
// null takes the call, { status, reason } rejects it there.
//
// preconditions (default true): offer them on dial(), and use them on an
// incoming call whose offer carries them. qos_wait(cb, { video }) is called
// once per call that uses them and calls cb() when our own segment is ready
// (the QCI 1 bearer on the IMS PDN, and QCI 2 for a call with video);
// without it our segment counts as ready at once.
export function create(o)
{
	let self = {
		role: 'uac',       // uac (dial) | uas (incoming)
		uas: null,         // { invite, local, peer, rr, rseq, answer_buf, ... } while incoming
		state: 'idle',     // idle | calling | early | incoming | answering | confirmed | cancelling | terminating | ended
		call_id: o.call_id ?? (rnd_hex(12) + '@' + hostport(o.ue_addr)),
		from_tag: o.from_tag ?? rnd_hex(6),
		to_tag: null,
		target: null,      // the Request-URI of the INVITE
		remote: null,      // the remote target (Contact of the answer)
		route_set: null,   // from Record-Route, reversed (RFC 3261 12.1.2)
		cseq: 0,
		invite: null,      // { branch, cseq, buf }
		answer: null,      // the SDP answer
		prack_done: {},    // RSeq -> true
		status: null,      // the INVITE's final status
		ended: null,       // why
		pre: null,         // preconditions: { local, remote, told_local, prack_ok, update_sent, rung }
	};

	let log = o.log ?? (() => null);
	let timer = o.timer;
	let t1 = o.t1 ?? 500, t2 = o.t2 ?? 4000;
	let txs = {};          // branch -> { method, timers, cb }
	let ev = () => null;
	let session = time();
	let version = session;
	let next_ver = () => ++version;
	let on_local_ready = null;     // set below, per role
	let offer_fn = null;           // MO: builds our offer (dial opts.offer)

	// our segment: the hook (or at once), then on_local_ready()
	// what = { video }: a call with video waits for its video bearer too
	let qos_start = (what) => {
		let done = false;
		let go = () => {
			if (done || self.state == 'ended' || !self.pre)
				return;
			done = true;
			self.pre.local = true;
			log('info', 'call: local QoS ready');
			on_local_ready?.();
		};
		if (o.qos_wait)
			o.qos_wait(go, what ?? {});
		else
			timer(0, go);
	};

	let default_route = length(o.route ?? []) ? o.route : [ sprintf('<sip:%s;lr>', hostport(o.pcscf.addr, o.pcscf.port_s)) ];
	// ;video (RFC 3840): this UE takes video calls (GSMA IR.94 2.2.1, the
	// same tag as in the REGISTER); only when the line does (option video)
	let contact = sprintf('<sip:%s@%s>;+sip.instance="<%s>";+g.3gpp.icsi-ref="%s"%s',
		o.contact_user, hostport(o.ue_addr, o.port_s), o.imei_urn, MMTEL, o.video ? ';video' : '');

	let emit = (name, data) => {
		log('info', sprintf('call: %s%s', name, data != null ? sprintf(' %J', data) : ''));
		ev(name, data);
	};

	let tx_stop = (branch) => {
		let t = txs[branch];
		if (!t)
			return;
		t.retx?.cancel();
		t.timeout?.cancel();
		delete txs[branch];
	};

	// one client transaction (RFC 3261 17.1): Timer A/E from T1 doubling (E
	// capped at T2), Timer B/F = 64*T1. An INVITE stops retransmitting on the
	// first provisional and lives on until its final response.
	let tx_start = (method, branch, buf, cb) => {
		let t = { method: method, wait: t1, cb: cb, buf: buf };
		txs[branch] = t;
		t.timeout = timer(64 * t1, () => {
			if (txs[branch] !== t)
				return;
			tx_stop(branch);
			cb(null);      // timeout
		});
		let tick;
		tick = () => {
			if (txs[branch] !== t)
				return;
			o.send(t.buf, o.pcscf.addr, o.pcscf.port_s, o.port_c);
			t.retx = timer(t.wait, tick);
			t.wait = (method == 'INVITE' || t.wait * 2 <= t2) ? t.wait * 2 : t2;
		};
		tick();
	};

	let via = (branch) => sprintf('SIP/2.0/UDP %s;branch=%s;rport', hostport(o.ue_addr, o.port_s), branch);

	let common = (hs) => {
		push(hs, [ 'Security-Verify', o.sec_verify ]);
		push(hs, [ 'Require', 'sec-agree' ]);
		push(hs, [ 'Proxy-Require', 'sec-agree' ]);
		push(hs, [ 'P-Access-Network-Info', o.pani ]);
		push(hs, [ 'User-Agent', o.user_agent ?? 'wwand-ims' ]);
		return hs;
	};

	let to_hdr = () => sprintf('<%s>%s', self.target, self.to_tag ? ';tag=' + self.to_tag : '');

	// the MO From: anonymous when the caller withholds the number (self.anon,
	// from dial()'s opts.privacy), else our IMPU. The same value goes on the
	// INVITE, CANCEL, ACK and every in-dialog request so the dialog ids match.
	// P-Preferred-Identity still carries the real IMPU and Privacy: id asks the
	// network to withhold it from the callee (RFC 3323/3325, TS 24.229 5.1.3).
	let mo_from = () => sprintf('%s;tag=%s',
		self.anon ? '"Anonymous" <sip:anonymous@anonymous.invalid>' : sprintf('<%s>', o.impu),
		self.from_tag);

	// a request inside the dialog (PRACK, BYE, ACK for 2xx). As UAS our From
	// is the INVITE's To with our tag, our To its From (RFC 3261 12.2.1.1)
	let in_dialog = (method, branch, cseq, extra, body) => {
		let hs = [ [ 'Via', via(branch) ], [ 'Max-Forwards', '70' ] ];
		for (let r in self.route_set ?? default_route)
			push(hs, [ 'Route', r ]);
		if (self.role == 'uas') {
			push(hs, [ 'From', self.uas.local ]);
			push(hs, [ 'To', self.uas.peer ]);
		}
		else {
			push(hs, [ 'From', mo_from() ]);
			push(hs, [ 'To', to_hdr() ]);
		}
		push(hs, [ 'Call-ID', self.call_id ]);
		push(hs, [ 'CSeq', sprintf('%d %s', cseq, method) ]);
		for (let h in extra ?? [])
			push(hs, h);
		common(hs);
		return SIP.build(sprintf('%s %s SIP/2.0', method, self.remote ?? self.target), hs, body);
	};

	let finish = (why, data) => {
		if (self.state == 'ended')
			return;
		self.state = 'ended';
		self.ended = why;
		for (let b in keys(txs))
			tx_stop(b);
		emit('ended', { ...(data ?? {}), reason: why });
	};

	// ACK for a final non-2xx: hop by hop, the INVITE's branch and Route
	let ack_error = (msg) => {
		let hs = [ [ 'Via', via(self.invite.branch) ], [ 'Max-Forwards', '70' ] ];
		for (let r in default_route)
			push(hs, [ 'Route', r ]);
		push(hs, [ 'From', mo_from() ]);
		push(hs, [ 'To', SIP.get(msg, 'to') ]);
		push(hs, [ 'Call-ID', self.call_id ]);
		push(hs, [ 'CSeq', sprintf('%d ACK', self.invite.cseq) ]);
		o.send(SIP.build(sprintf('ACK %s SIP/2.0', self.target), common(hs), ''),
			o.pcscf.addr, o.pcscf.port_s, o.port_c);
	};

	let ack_2xx = () => {
		o.send(in_dialog('ACK', 'z9hG4bK' + rnd_hex(8), self.invite.cseq), o.pcscf.addr, o.pcscf.port_s, o.port_c);
	};

	// the dialog state a response with a To tag carries (RFC 3261 12.1.2)
	let learn_dialog = (msg) => {
		let tag = SIP.param(SIP.get(msg, 'to'), 'tag');
		if (tag != null)
			self.to_tag = tag;
		let c = SIP.get(msg, 'contact');
		if (c)
			self.remote = SIP.uri_of(c);
		let rr = SIP.all(msg, 'record-route');
		if (length(rr))
			self.route_set = reverse(rr);
	};

	// an UPDATE in the dialog with an SDP offer; cb(response or null)
	let send_update = (body, cb) => {
		let branch = 'z9hG4bK' + rnd_hex(8);
		let buf = in_dialog('UPDATE', branch, ++self.cseq,
			[ [ 'Contact', contact ], [ 'Content-Type', 'application/sdp' ] ], body);
		tx_start('UPDATE', branch, buf, cb);
	};

	// MO: tell the far end our segment is up (RFC 3312 5.1), once the early
	// dialog has its answer and the PRACK went through
	let mo_update = () => {
		let p = self.pre;
		// an UPDATE offer is only allowed once the INVITE offer has its answer
		// (RFC 3311 5): a 180 without SDP (Vodafone skips the 183) is not one
		if (!p || !p.local || p.told_local || p.update_sent || !p.prack_ok || !p.answered || self.state != 'early')
			return;
		p.update_sent = true;
		send_update(offer_fn({ local: true, remote: p.remote }, next_ver()), (r) => {
			if (!r || r.status >= 300)
				return log('warn', sprintf('call: UPDATE %s', r ? r.status : 'timed out'));
			p.told_local = true;
			let q = qos_parse(r.body);
			if (q)
				p.remote = q.local;
		});
	};

	// false for a retransmitted reliable provisional (RFC 3262 4: same RSeq)
	let prack = (msg) => {
		let rseq = SIP.get(msg, 'rseq');
		if (rseq == null)
			return true;
		if (self.prack_done[rseq])
			return false;
		self.prack_done[rseq] = true;
		let branch = 'z9hG4bK' + rnd_hex(8);
		let buf = in_dialog('PRACK', branch, ++self.cseq,
			[ [ 'RAck', sprintf('%s %d INVITE', rseq, self.invite.cseq) ] ]);
		tx_start('PRACK', branch, buf, (r) => {
			if (!r)
				return log('warn', 'call: PRACK timed out');
			if (self.pre) {
				self.pre.prack_ok = true;
				mo_update();
			}
		});
		return true;
	};

	let on_invite_response = (msg) => {
		let t = txs[self.invite.branch];

		if (msg.status < 200) {
			if (t) {
				t.retx?.cancel();
				t.retx = null;
				t.timeout?.cancel();
				t.timeout = null;
			}
			if (msg.status == 100) {
				self.got_1xx = true;
				emit('trying');
				// a hangup before any provisional: the CANCEL may go now (RFC 3261 9.1)
				if (self.cancel_pending)
					self.cancel();
				return;
			}
			learn_dialog(msg);
			self.got_1xx = true;
			if (self.state == 'calling')
				self.state = 'early';
			if (self.cancel_pending)
				return self.cancel();
			if (length(msg.body ?? '')) {
				self.answer = msg.body;
				if (self.pre) {
					let q = qos_parse(msg.body);
					if (!q) {
						log('info', 'call: the answer has no preconditions; going on without');
						self.pre = null;
					}
					else {
						self.pre.remote = q.local;
						self.pre.answered = true;
					}
				}
			}
			let req = lc(SIP.get(msg, 'require') ?? '');
			if (index(req, '100rel') >= 0) {
				if (!prack(msg))
					return;
			}
			else if (self.pre) {
				self.pre.prack_ok = true;
				mo_update();
			}
			emit(msg.status == 180 ? 'ringing' : 'progress', { status: msg.status, phrase: msg.reason,
				sdp: length(msg.body ?? '') > 0, body: length(msg.body ?? '') ? msg.body : null });
			return;
		}

		self.status = msg.status;

		if (msg.status < 300) {
			let first = (self.state != 'confirmed' && self.state != 'terminating');
			tx_stop(self.invite.branch);
			learn_dialog(msg);
			if (length(msg.body ?? ''))
				self.answer = msg.body;
			ack_2xx();
			if (first) {
				let cancelled = (self.state == 'cancelling');
				self.state = 'confirmed';
				emit('answered', { status: msg.status, body: self.answer });
				if (cancelled)    // the answer crossed our CANCEL: end it properly
					self.hangup();
			}
			return;
		}

		// a retransmitted final is ACKed again; the transaction is gone by then
		ack_error(msg);
		if (self.state == 'ended')
			return;
		tx_stop(self.invite.branch);
		finish(self.state == 'cancelling' && msg.status == 487 ? 'cancelled' : 'rejected',
			{ status: msg.status, phrase: msg.reason, warning: SIP.get(msg, 'warning') });
	};

	// dial(number, cb(event, data)); events: trying, progress, ringing,
	// answered, ended { reason, status? }
	// opts.offer(qos, version): the SDP offer to send (a B2BUA's other leg,
	// see sdp_relay); default our own AMR-WB/AMR offer
	self.dial = function(number, cb, opts) {
		ev = cb ?? ev;
		if (is_emergency(number))
			return finish('refused', { detail: 'emergency calls are not supported yet' });
		let uri = tel_uri(number);
		if (!uri)
			return finish('refused', { detail: 'not an E.164 number: ' + number });

		self.target = uri;
		self.state = 'calling';
		self.anon = !!opts?.privacy;	// CLIR: withhold our number from the callee
		// a B2BUA builds our SDP with its own o= session id; every later SDP
		// of this leg (reoffer, an answer in the dialog) must keep it and
		// count its version up (RFC 3264 8), so it is taken over here
		if (opts?.session != null)
			session = version = opts.session;
		let branch = 'z9hG4bK' + rnd_hex(8);
		if (o.preconditions !== false)
			self.pre = { local: false, remote: false };
		offer_fn = opts?.offer ?? ((qos, ver) => sdp_offer(o.ue_addr, o.rtp_port, session, qos, ver));
		let body = offer_fn(self.pre ? { local: false, remote: false } : null, version);
		let hs = [ [ 'Via', via(branch) ], [ 'Max-Forwards', '70' ] ];
		for (let r in default_route)
			push(hs, [ 'Route', r ]);
		push(hs, [ 'From', mo_from() ]);
		push(hs, [ 'To', sprintf('<%s>', uri) ]);
		push(hs, [ 'Call-ID', self.call_id ]);
		push(hs, [ 'CSeq', sprintf('%d INVITE', ++self.cseq) ]);
		push(hs, [ 'Contact', contact ]);
		push(hs, [ 'P-Preferred-Identity', sprintf('<%s>', o.impu) ]);
		if (self.anon)
			push(hs, [ 'Privacy', 'id' ]);
		push(hs, [ 'P-Preferred-Service', MMTEL_URN ]);
		push(hs, [ 'Accept-Contact', sprintf('*;+g.3gpp.icsi-ref="%s"', MMTEL) ]);
		push(hs, [ 'Supported', self.pre ? '100rel, precondition, timer, replaces' : '100rel, timer, replaces' ]);
		push(hs, [ 'Allow', ALLOW ]);
		push(hs, [ 'Content-Type', 'application/sdp' ]);
		common(hs);

		on_local_ready = mo_update;
		if (self.pre)
			qos_start({ video: sdp_has_video(body) });
		let buf = SIP.build(sprintf('INVITE %s SIP/2.0', uri), hs, body);
		self.invite = { branch: branch, cseq: self.cseq, buf: buf, route: default_route };
		tx_start('INVITE', branch, buf, (r) => {
			if (!r)
				finish('timeout', { state: self.state });
		});
	};

	// CANCEL before the answer (only after a provisional, RFC 3261 9.1)
	self.cancel = function() {
		if (self.state != 'early' && !(self.state == 'calling' && self.got_1xx))
			return false;
		self.cancel_pending = false;
		self.state = 'cancelling';
		let hs = [ [ 'Via', via(self.invite.branch) ], [ 'Max-Forwards', '70' ] ];
		for (let r in default_route)
			push(hs, [ 'Route', r ]);
		push(hs, [ 'From', mo_from() ]);
		push(hs, [ 'To', sprintf('<%s>', self.target) ]);
		push(hs, [ 'Call-ID', self.call_id ]);
		push(hs, [ 'CSeq', sprintf('%d CANCEL', self.invite.cseq) ]);
		let buf = SIP.build(sprintf('CANCEL %s SIP/2.0', self.target), common(hs), '');
		// the CANCEL has the INVITE's branch; keyed apart so both live
		tx_start('CANCEL', self.invite.branch + '/cancel', buf, (r) => {
			if (!r)
				finish('timeout', { state: 'cancelling' });
		});
		return true;
	};

	// BYE once confirmed; CANCEL while early. cb() once it is over.
	self.hangup = function(cb) {
		if (cb)
			ev = ((prev) => (n, d) => { prev(n, d); if (n == 'ended') cb(d); })(ev);
		if (self.state == 'early' || (self.state == 'calling' && self.got_1xx))
			return self.cancel();
		// before any provisional a CANCEL may not go yet (RFC 3261 9.1): it
		// goes with the first one; the call ends with the 487 then
		if (self.state == 'calling') {
			self.cancel_pending = true;
			return true;
		}
		if (self.state == 'incoming')
			return self.reject(603, 'Decline');
		if (self.state == 'answering') {
			self.uas.bye_after_ack = true;    // the dialog is not confirmed yet
			return true;
		}
		if (self.state != 'confirmed') {
			if (self.state != 'ended' && self.state != 'terminating')
				finish('local', null);
			return false;
		}
		self.state = 'terminating';
		let branch = 'z9hG4bK' + rnd_hex(8);
		tx_start('BYE', branch, in_dialog('BYE', branch, ++self.cseq), (r) => {
			finish('local', r ? { status: r.status } : { detail: 'BYE timed out' });
		});
		return true;
	};

	// answer a request from the network (it came P:port_c -> U:port_s; the
	// answer goes U:port_c -> P:port_s, see the top of the file)
	let reply = (req, status, reason, extra, body) => {
		o.send(SIP.response(req, status, reason, { headers: extra }, body), o.pcscf.addr, o.pcscf.port_s, o.port_c);
	};
	let reply_raw = (buf) => o.send(buf, o.pcscf.addr, o.pcscf.port_s, o.port_c);

	// ---- incoming (UAS, RFC 3261 13.3 / 17.2.1, RFC 3262 3) --------------------
	//
	// INVITE   -> 100, then 180 (reliable with RSeq when the INVITE requires
	//             100rel; retransmitted until the PRACK); `incoming` event;
	// accept() -> 200 with the SDP answer, retransmitted (Timer G) until the
	//             ACK, which confirms the dialog (`answered`); no ACK within
	//             64*T1 (Timer H) -> BYE;
	// reject() -> a final error; CANCEL from the network -> 200 + 487.
	// Responses go U:port_c -> P:port_s, as reply() (see the top of the file).

	let uas_send = (buf) => o.send(buf, o.pcscf.addr, o.pcscf.port_s, o.port_c);

	// a response to the INVITE: with our To tag (not on 100) and, for one that
	// makes the dialog, its Record-Route copied (RFC 3261 12.1.1)
	let uas_resp = (status, reason, extra, body) => {
		let u = self.uas;
		let hs = [];
		if (status > 100)
			for (let r in u.rr)
				push(hs, [ 'Record-Route', r ]);
		for (let h in extra ?? [])
			push(hs, h);
		return SIP.response(u.invite, status, reason, { to_tag: status > 100 ? self.from_tag : null, headers: hs }, body);
	};

	let uas_stop = () => {
		let u = self.uas;
		u.retx?.cancel();
		u.retx = null;
		u.timeout?.cancel();
		u.timeout = null;
	};

	// send buf now and again at T1, 2*T1, ... capped at T2, until stopped;
	// on_timeout after 64*T1
	let uas_repeat = (buf, on_timeout) => {
		let u = self.uas;
		uas_stop();
		u.last = buf;
		let wait = t1;
		let tick;
		tick = () => {
			if (u.last !== buf)
				return;
			uas_send(buf);
			u.retx = timer(wait, tick);
			wait = (wait * 2 <= t2) ? wait * 2 : t2;
		};
		tick();
		u.timeout = timer(64 * t1, () => {
			if (u.last !== buf)
				return;
			uas_stop();
			on_timeout();
		});
	};

	let uas_final_error = (status, reason, why, extra) => {
		let buf = uas_resp(status, reason, extra);
		uas_stop();
		self.uas.last = buf;
		uas_send(buf);        // the network ACKs it hop by hop; nothing waits
		finish(why, { status: status, phrase: reason });
	};

	// MT with preconditions: once the 183 is PRACKed, tell the caller when our
	// segment is up (UPDATE, unless an answer of ours already said so), and
	// alert (180) when both segments are (RFC 3312 5.1; 24.229 6.1.2)
	let mt_ring = () => {
		let p = self.pre, u = self.uas;
		if (!p.local || !p.remote || !p.told_local || p.rung || u.hold || self.state != 'incoming')
			return;
		p.rung = true;
		// reliable like the 183 before it (the INVITE supports 100rel: we used it)
		uas_repeat(uas_resp(180, 'Ringing', [ [ 'Contact', contact ], [ 'Allow', ALLOW ],
			[ 'Require', '100rel' ], [ 'RSeq', sprintf('%d', ++u.rseq) ] ]),
			() => log('warn', 'call: no PRACK for the 180'));
		emit('incoming', { from: u.peer, offer: true, preconditions: true });
	};

	let mt_check = () => {
		let p = self.pre;
		if (!p || self.state != 'incoming')
			return;
		if (p.local && !p.told_local && p.prack_ok && !p.update_sent) {
			p.update_sent = true;
			let body = sdp_answer(self.offer, o.ue_addr, o.rtp_port, session, { local: true, remote: p.remote }, next_ver(), o.codecs, o.video_port);
			send_update(body, (r) => {
				if (!r || r.status >= 300)
					return log('warn', sprintf('call: UPDATE %s', r ? r.status : 'timed out'));
				p.told_local = true;
				let q = qos_parse(r.body);
				if (q)
					p.remote = q.local;
				mt_ring();
			});
			return;
		}
		mt_ring();
	};

	// incoming(msg, cb(event, data)): msg is the parsed initial INVITE.
	// Events: incoming { from, offer }, answered, ended { reason, ... }
	self.incoming = function(msg, cb) {
		ev = cb ?? ev;
		self.role = 'uas';
		self.state = 'incoming';
		self.call_id = SIP.get(msg, 'call-id');
		let req = lc(SIP.get(msg, 'require') ?? '');
		self.uas = {
			invite: msg,
			branch: SIP.param(SIP.all(msg, 'via')[0], 'branch'),
			rr: SIP.all(msg, 'record-route'),
			local: SIP.get(msg, 'to') + ';tag=' + self.from_tag,
			peer: SIP.get(msg, 'from'),
			reliable: index(req, '100rel') >= 0,
			rseq: 0,
		};
		self.route_set = length(self.uas.rr) ? self.uas.rr : null;    // UAS: in order
		self.remote = SIP.uri_of(SIP.get(msg, 'contact') ?? '');
		self.target = self.remote;
		self.offer = msg.body;

		uas_send(uas_resp(100, 'Trying'));

		// o.admit(msg): whether the LAN side can take the call at all, asked
		// before anything is answered. Turned away here, the network gets its
		// final response before any 183, sets up no voice bearer and goes on
		// with its call forwarding (voicemail); answered first and rejected
		// after, the network was told yes and then no in the same breath.
		// null, or { status, reason } to reject with.
		let no = o.admit?.(msg);
		if (no)
			return uas_final_error(no.status, no.reason, 'rejected');

		// preconditions (RFC 3312): when the offer carries them and the
		// INVITE supports or requires the extension (and we may use them)
		let q = qos_parse(msg.body);
		let ext = index(req, 'precondition') >= 0 || index(lc(SIP.get(msg, 'supported') ?? ''), 'precondition') >= 0;
		if (index(req, 'precondition') >= 0 && (!q || o.preconditions === false))
			return uas_final_error(420, 'Bad Extension', 'rejected', [ [ 'Unsupported', 'precondition' ] ]);
		// used whenever the offer has them and the INVITE supports or requires
		// the extension, as a phone does. (On Vodafone DE they looked broken
		// until the 18x also went on the U:port_c -> P:port_s pair; see
		// tools/ims-register.uc send(). HW 2026-11-14 mt15: 183, PRACK,
		// QCI 1, UPDATE, 180, ringback, 200, ACK.)
		let want = true;
		if (q && ext && want && o.preconditions !== false)
			self.pre = { local: false, remote: q.local, told_local: false };

		self.answer = sdp_answer(msg.body, o.ue_addr, o.rtp_port, session,
			self.pre ? { local: false, remote: self.pre.remote, conf: !self.pre.remote } : null, version, o.codecs, o.video_port);
		if (!self.answer)
			return uas_final_error(488, 'Not Acceptable Here', 'rejected');

		if (self.pre) {
			// o.alert_delay holds the 180 back here too: at the earliest that
			// long after the INVITE, and once both segments are up
			if (o.alert_delay > 0) {
				self.uas.hold = true;
				timer(o.alert_delay, () => {
					self.uas.hold = false;
					mt_ring();
				});
			}
			// 183 with the answer (reliable, RFC 3312 requires it); the 180
			// waits until both segments are up (mt_check)
			// Require: precondition, as RFC 3312 11 wants on the response
			// with an answer that uses them
			on_local_ready = mt_check;
			uas_repeat(uas_resp(183, 'Session Progress', [ [ 'Contact', contact ], [ 'Allow', ALLOW ],
				[ 'Require', '100rel, precondition' ], [ 'RSeq', sprintf('%d', ++self.uas.rseq) ],
				[ 'Content-Type', 'application/sdp' ] ], self.answer),
				() => log('warn', 'call: no PRACK for the 183'));
			qos_start({ video: sdp_has_video(self.answer) });
			return;
		}

		// o.mt_mode 'rel183' (a test mode): the answer in a reliable 183 first,
		// the 180 once it is PRACKed (early answer without preconditions)
		if (o.mt_mode == 'rel183') {
			self.uas.ring_after_prack = true;
			self.uas.early_answer = true;
			uas_repeat(uas_resp(183, 'Session Progress', [ [ 'Contact', contact ], [ 'Allow', ALLOW ],
				[ 'Require', '100rel' ], [ 'RSeq', sprintf('%d', ++self.uas.rseq) ],
				[ 'Content-Type', 'application/sdp' ] ], self.answer),
				() => log('warn', 'call: no PRACK for the reliable 183'));
			return;
		}

		let ring = () => {
			if (self.state != 'incoming')
				return;    // answered, rejected or cancelled meanwhile
			let ex = [ [ 'Contact', contact ], [ 'Allow', ALLOW ] ];
			if (self.uas.reliable) {
				push(ex, [ 'Require', '100rel' ], [ 'RSeq', sprintf('%d', ++self.uas.rseq) ]);
				uas_repeat(uas_resp(180, 'Ringing', ex), () => log('warn', 'call: no PRACK for the 180'));
			}
			else
				uas_send(uas_resp(180, 'Ringing', ex));
		};
		// o.alert_delay (ms): the 180 that late, only the 100 before it. When
		// the network rings several devices of one number (MultiSIM), our
		// at-once 180 may decide things before a device in idle has been
		// paged. The phone or PBX is offered the call at once all the same.
		if (o.alert_delay > 0)
			timer(o.alert_delay, ring);
		else
			ring();
		emit('incoming', { from: self.uas.peer, offer: length(msg.body ?? '') > 0 });
	};

	// false while preconditions still run (before our 180): a 200 then would
	// come before the 183's PRACK (RFC 3262 3) and before our QoS is up; the
	// caller accepts again on the 'incoming' event
	self.accept = function() {
		if (self.role != 'uas' || self.state != 'incoming')
			return false;
		if (self.pre && !self.pre.rung)
			return false;
		self.state = 'answering';
		let hs = [ [ 'Contact', contact ], [ 'Allow', ALLOW ], [ 'Supported', '100rel, precondition, timer, replaces' ] ];
		let sdp_done = self.pre || self.uas.early_answer;   // offer/answer done in a reliable 183
		if (!sdp_done)
			push(hs, [ 'Content-Type', 'application/sdp' ]);
		let buf = uas_resp(200, 'OK', hs, sdp_done ? '' : self.answer);
		uas_repeat(buf, () => {
			// Timer H: no ACK. The dialog is up on the other side; end it
			log('warn', 'call: no ACK for the 200, sending BYE');
			self.state = 'confirmed';
			self.hangup();
		});
		return true;
	};

	self.reject = function(status, reason) {
		if (self.role != 'uas' || self.state != 'incoming')
			return false;
		uas_final_error(status ?? 603, reason ?? 'Decline', 'rejected');
		return true;
	};

	// the requests of an incoming call that are not in-dialog ones; true when handled
	let uas_request = (msg) => {
		let m = msg.method, u = self.uas;
		let branch = SIP.param(SIP.all(msg, 'via')[0], 'branch');
		if (m == 'INVITE' && branch == u.branch) {
			if (u.last)       // a retransmission: repeat our latest answer
				uas_send(u.last);
			return true;
		}
		if (m == 'CANCEL') {
			uas_send(SIP.response(msg, 200, 'OK', { to_tag: self.from_tag }));
			if (self.state == 'incoming')
				uas_final_error(487, 'Request Terminated', 'cancelled');
			return true;
		}
		if (m == 'PRACK') {
			reply(msg, 200, 'OK');
			if (self.state == 'incoming') {
				uas_stop();
				if (u.ring_after_prack) {
					u.ring_after_prack = false;
					uas_send(uas_resp(180, 'Ringing', [ [ 'Contact', contact ], [ 'Allow', ALLOW ] ]));
					emit('incoming', { from: u.peer, offer: true, early_answer: true });
				}
				if (self.pre) {
					self.pre.prack_ok = true;
					mt_check();
				}
			}
			return true;
		}
		if (m == 'UPDATE' && self.pre && self.state == 'incoming') {
			// the caller reports its segment; we answer with ours as it is now
			let q = qos_parse(msg.body);
			if (q)
				self.pre.remote = q.local;
			let has = length(msg.body ?? '') > 0;
			let ans = has ? sdp_answer(msg.body, o.ue_addr, o.rtp_port, session,
				{ local: self.pre.local, remote: self.pre.remote }, next_ver(), o.codecs, o.video_port) : '';
			let ex = [ [ 'Contact', contact ] ];
			if (has)
				push(ex, [ 'Content-Type', 'application/sdp' ]);
			reply(msg, 200, 'OK', ex, ans ?? '');
			if (has && self.pre.local)
				self.pre.told_local = true;
			mt_check();
			return true;
		}
		if (m == 'ACK' && self.state == 'answering') {
			uas_stop();
			u.last = null;
			self.state = 'confirmed';
			emit('answered', { status: 200 });
			if (u.bye_after_ack)
				self.hangup();
			return true;
		}
		return false;
	};

	// ---- offers inside the confirmed dialog, both ways -------------------------
	//
	// A B2BUA (sipd) sets self.on_offer to see the network's re-INVITE and
	// UPDATE once the call is up, and answers them through `respond`:
	//
	//   self.on_offer(method, body, respond) -> true when it answers (now or later)
	//   respond(status, reason, build, on_ack)
	//     build(session, version, qos) -> the SDP of the response, or null
	//     on_ack(body): an offerless re-INVITE gets our offer in the 200, the
	//       network's answer comes in the ACK and goes there
	//
	// Without it (or when it returns false) the offer is answered here, as
	// before: AMR-WB/AMR from the offer. That is only right while the codec
	// cannot change, which a B2BUA cannot promise its other leg.
	//
	// self.reoffer(method, build, cb) sends one of ours: re-INVITE or UPDATE
	// with build(session, version, qos) as the offer, cb(response or null).
	//
	// One offer at a time in each direction (RFC 3261 14.1/14.2): theirs while
	// ours runs gets 491, a second of theirs while the first is unanswered 500
	// with Retry-After.

	let st_offer = null;      // the network's offer being answered: { branch, cseq, method, last, done, ... }
	let my_offer = null;      // ours in flight: { method, branch, cseq }
	let my_ack = null;        // the ACK of our last re-INVITE 2xx: { cseq, buf } (resent on a 2xx retransmission)

	let in_dialog_qos = (q) => (self.pre && q) ? { local: self.pre.local, remote: q.local } : null;

	let st_stop = () => {
		st_offer?.retx?.cancel();
		st_offer?.timeout?.cancel();
		if (st_offer) {
			st_offer.retx = null;
			st_offer.timeout = null;
		}
	};

	let offer_request = (msg) => {
		let m = msg.method;
		let branch = SIP.param(SIP.all(msg, 'via')[0], 'branch');
		let cs = SIP.cseq(msg);
		if (st_offer && st_offer.branch == branch) {      // a retransmission
			if (st_offer.last)
				reply_raw(st_offer.last);
			return true;
		}
		if (my_offer) {
			reply(msg, 491, 'Request Pending');
			return true;
		}
		if (st_offer && !st_offer.done) {
			reply(msg, 500, 'Server Internal Error', [ [ 'Retry-After', '1' ] ]);
			return true;
		}
		st_stop();
		let c = SIP.get(msg, 'contact');
		if (c)
			self.remote = SIP.uri_of(c);   // a target refresh (RFC 3261 12.2.2)
		let has = length(msg.body ?? '') > 0;
		let q = has ? qos_parse(msg.body) : null;
		if (self.pre && q) {
			self.pre.remote = q.local;
			if (self.pre.local)
				self.pre.told_local = true;
		}
		let st = { branch: branch, cseq: cs?.seq, method: m, done: false, last: null, on_ack: null };
		st_offer = st;
		if (m == 'INVITE') {
			st.last = SIP.response(msg, 100, 'Trying', {}, '');
			reply_raw(st.last);
		}
		let respond = (status, reason, build, on_ack) => {
			if (st.done || st_offer !== st)
				return false;
			st.done = true;
			let ex = [ [ 'Contact', contact ] ];
			let body = (status < 300 && build) ? build(session, next_ver(), in_dialog_qos(q)) : null;
			if (status >= 300 && status < 400)
				body = null;
			if (body)
				push(ex, [ 'Content-Type', 'application/sdp' ]);
			if (status == 491 || status == 500)
				push(ex, [ 'Retry-After', '1' ]);
			let buf = SIP.response(msg, status, reason, { headers: ex }, body ?? '');
			st.last = buf;
			st.on_ack = on_ack;
			if (m != 'INVITE' || status >= 300) {
				reply_raw(buf);
				return true;
			}
			// a 2xx to an INVITE is ours to resend until the ACK (RFC 3261
			// 13.3.1.4); without one the dialog is broken: BYE
			let wait = t1, tick;
			tick = () => {
				if (st_offer !== st || !st.last)
					return;
				reply_raw(buf);
				st.retx = timer(wait, tick);
				wait = (wait * 2 <= t2) ? wait * 2 : t2;
			};
			tick();
			st.timeout = timer(64 * t1, () => {
				if (st_offer !== st || !st.retx)
					return;
				st_stop();
				log('warn', 'call: no ACK for the 200 to a re-INVITE, sending BYE');
				self.hangup();
			});
			return true;
		};
		if (self.on_offer?.(m, has ? msg.body : null, respond))
			return true;
		// nobody else answers it: here, from the offer itself
		st_offer = null;
		let qos = in_dialog_qos(q);
		let ex = [ [ 'Contact', contact ] ];
		if (has)
			push(ex, [ 'Content-Type', 'application/sdp' ]);
		reply(msg, 200, 'OK', ex, has ? (sdp_answer(msg.body, o.ue_addr, o.rtp_port, session, qos, next_ver(), o.codecs, o.video_port) ??
			sdp_offer(o.ue_addr, o.rtp_port, session, qos, next_ver())) : '');
		return true;
	};

	let on_request = (msg) => {
		let m = msg.method;
		if (self.role == 'uas' && uas_request(msg))
			return true;
		if (m == 'ACK') {
			// the ACK of our 2xx to a re-INVITE of theirs; an offerless one
			// carries their answer
			let cs = SIP.cseq(msg);
			if (st_offer && st_offer.method == 'INVITE' && cs?.seq == st_offer.cseq && st_offer.retx) {
				st_stop();
				let cb = st_offer.on_ack;
				st_offer.on_ack = null;
				if (cb && length(msg.body ?? ''))
					cb(msg.body);
			}
			return true;
		}
		if ((m == 'UPDATE' || m == 'INVITE') && self.state == 'confirmed')
			return offer_request(msg);
		if (m == 'BYE') {
			reply(msg, 200, 'OK');
			let rs = SIP.all(msg, 'reason');
			finish('remote', length(rs) ? { cause: join(', ', rs) } : null);
			return true;
		}
		if (m == 'UPDATE' || m == 'INVITE') {
			// a session refresh or an offer: answer with what we offered
			let has = length(msg.body ?? '') > 0;
			let ex = [ [ 'Contact', contact ] ];
			if (has)
				push(ex, [ 'Content-Type', 'application/sdp' ]);
			let c = SIP.get(msg, 'contact');
			if (c)
				self.remote = SIP.uri_of(c);
			let q = has ? qos_parse(msg.body) : null;
			if (self.pre && q) {
				self.pre.remote = q.local;
				if (self.pre.local)
					self.pre.told_local = true;
			}
			let qos = (self.pre && q) ? { local: self.pre.local, remote: self.pre.remote } : null;
			reply(msg, 200, 'OK', ex, has ? (sdp_answer(msg.body, o.ue_addr, o.rtp_port, session, qos, next_ver(), o.codecs, o.video_port) ??
				sdp_offer(o.ue_addr, o.rtp_port, session, qos, next_ver())) : '');
			return true;
		}
		// the progress of a transfer we asked for (REFER, RFC 3515 2.4.4): to
		// whoever placed the REFER; the 200 is ours to give either way
		if (m == 'NOTIFY' && self.on_notify) {
			reply(msg, 200, 'OK');
			self.on_notify({ event: SIP.get(msg, 'event'), state: SIP.get(msg, 'subscription-state'),
				type: SIP.get(msg, 'content-type'), body: msg.body ?? '' });
			return true;
		}
		if (m == 'OPTIONS' || m == 'NOTIFY' || m == 'INFO') {
			reply(msg, 200, 'OK');
			return true;
		}
		reply(msg, 405, 'Method Not Allowed', [ [ 'Allow', ALLOW ] ]);
		return true;
	};

	// a received SIP message; false when it is not this call's
	self.on_message = function(buf) {
		let msg = SIP.parse(buf);
		if (!msg || SIP.get(msg, 'call-id') != self.call_id)
			return false;

		if (msg.method)
			return on_request(msg);

		let cs = SIP.cseq(msg);
		let branch = SIP.param(SIP.all(msg, 'via')[0], 'branch');
		if (!cs)
			return true;

		if (cs.method == 'INVITE' && branch == self.invite?.branch)
			on_invite_response(msg);
		else if (cs.method == 'CANCEL') {
			if (msg.status >= 200)
				tx_stop(self.invite.branch + '/cancel');
		}
		else {
			let t = txs[branch];
			if (t && msg.status >= 200) {
				tx_stop(branch);
				t.cb(msg);
			}
			else if (t && t.method == 'INVITE') {
				// a provisional to our re-INVITE: no more retransmissions
				// (RFC 3261 17.1.1.2); Timer B still bounds the wait
				t.retx?.cancel();
				t.retx = null;
			}
			else if (!t && cs.method == 'INVITE' && msg.status >= 200 && msg.status < 300 &&
			         my_ack && my_ack.cseq == cs.seq)
				// the 2xx again: our ACK was lost (RFC 3261 13.2.2.4)
				o.send(my_ack.buf, o.pcscf.addr, o.pcscf.port_s, o.port_c);
		}
		return true;
	};

	// Explicit Communication Transfer (TS 24.629 4.5.2.2): a REFER to the
	// remote party in this confirmed dialog. refer_to is the Refer-To value
	// as it goes out (a blind transfer: the target's URI; a consultative one:
	// that URI with ?Replaces= naming the other dialog, RFC 3891). cb(the
	// final response, or null on a timeout). The progress comes as NOTIFYs
	// with Event: refer, handed to self.on_notify when set. false when the
	// dialog is not confirmed.
	self.refer = function(refer_to, cb) {
		if (self.state != 'confirmed')
			return false;
		let branch = 'z9hG4bK' + rnd_hex(8);
		let buf = in_dialog('REFER', branch, ++self.cseq, [ [ 'Contact', contact ], [ 'Refer-To', refer_to ],
			[ 'Referred-By', sprintf('<%s>', o.impu) ] ]);
		tx_start('REFER', branch, buf, (r) => cb?.(r));
		return true;
	};

	// the dialog's identifiers, for a Replaces another dialog names (RFC
	// 3891 3): ours and the remote party's tag, and where it can be reached
	self.dialog_id = () => ({
		call_id: self.call_id, local_tag: self.from_tag,
		remote_tag: (self.role == 'uas') ? SIP.param(self.uas?.peer, 'tag') : self.to_tag,
		remote_uri: (self.role == 'uas') ? SIP.uri_of(self.uas?.peer) : self.target,
	});

	// one offer of ours in the confirmed dialog (see "offers inside the
	// confirmed dialog" above); false when it cannot go now (not confirmed,
	// or an offer is already in flight either way: the caller answers 491)
	self.reoffer = function(method, build, cb) {
		if (self.state != 'confirmed' || my_offer || (st_offer && !st_offer.done))
			return false;
		// with preconditions in use, a later offer states them as met
		// (RFC 3312 5: the current status of both segments)
		let qos = self.pre ? { local: true, remote: true } : null;
		let body = build(session, next_ver(), qos);
		if (!body)
			return false;
		let branch = 'z9hG4bK' + rnd_hex(8);
		let cseq = ++self.cseq;
		let hs = [ [ 'Contact', contact ], [ 'Allow', ALLOW ], [ 'Content-Type', 'application/sdp' ] ];
		if (method == 'INVITE')
			push(hs, [ 'Supported', '100rel, timer, replaces' ]);
		let buf = in_dialog(method, branch, cseq, hs, body);
		my_offer = { method: method, branch: branch, cseq: cseq };
		tx_start(method, branch, buf, (r) => {
			my_offer = null;
			// a 2xx refreshes the remote target (RFC 3261 12.2.1.2): before
			// the ACK, which goes to it
			if (r && r.status < 300) {
				let c = SIP.get(r, 'contact');
				if (c)
					self.remote = SIP.uri_of(c);
			}
			if (r && method == 'INVITE') {
				if (r.status < 300) {
					let ack = in_dialog('ACK', 'z9hG4bK' + rnd_hex(8), cseq);
					my_ack = { cseq: cseq, buf: ack };
					o.send(ack, o.pcscf.addr, o.pcscf.port_s, o.port_c);
				}
				else    // hop by hop, the re-INVITE's branch (RFC 3261 17.1.1.3)
					o.send(in_dialog('ACK', branch, cseq), o.pcscf.addr, o.pcscf.port_s, o.port_c);
			}
			if (r && r.status < 300) {
				let q = qos_parse(r.body);
				if (self.pre && q)
					self.pre.remote = q.local;
			}
			cb?.(r);
		});
		return true;
	};

	return self;
}

// the 200 for an OPTIONS outside a dialog, or null when buf is not one. The
// Nokia/ALU P-CSCF pages the UE with one (Call-ID ...@paging-options) before
// it delivers an incoming INVITE: unanswered, the call goes to the mailbox.
// o: { ue_addr, port_s, contact_user, imei_urn }
export function options_ok(buf, o)
{
	let msg = SIP.parse(buf);
	if (!msg || msg.method != 'OPTIONS' || SIP.param(SIP.get(msg, 'to'), 'tag') != null)
		return null;
	return SIP.response(msg, 200, 'OK', { to_tag: rnd_hex(6), headers: [
		[ 'Contact', sprintf('<sip:%s@%s>;+sip.instance="<%s>";+g.3gpp.icsi-ref="%s"',
			o.contact_user, hostport(o.ue_addr, o.port_s), o.imei_urn, MMTEL) ],
		[ 'Allow', ALLOW ], [ 'Accept', 'application/sdp' ], [ 'Supported', '100rel, timer, replaces' ],
	] }, '');
}

// 481 for a request that belongs to no call we know (a CANCEL or BYE that
// comes after the call was forgotten), or null (an ACK, a response, or
// something else that needs no answer)
export function no_transaction(buf)
{
	let msg = SIP.parse(buf);
	if (!msg?.method || msg.method == 'ACK')
		return null;
	if (msg.method == 'INVITE' && SIP.param(SIP.get(msg, 'to'), 'tag') == null)
		return null;
	return SIP.response(msg, 481, 'Call/Transaction Does Not Exist', { to_tag: rnd_hex(6) }, '');
}

// the parsed message when buf is an initial INVITE (no To tag), else null:
// the caller then makes a call object for it and calls incoming()
export function initial_invite(buf)
{
	let msg = SIP.parse(buf);
	if (!msg || msg.method != 'INVITE' || SIP.param(SIP.get(msg, 'to'), 'tag') != null)
		return null;
	return msg;
}
