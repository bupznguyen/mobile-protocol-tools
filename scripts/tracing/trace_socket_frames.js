// trace_socket_frames.js
// Passive Frida runtime tracer for binary protocol framing inspection.
// Attaches to libc send() and recv() on authorized/self-instrumented builds,
// logging direction, FD, frame length, candidate 2-byte big/little-endian
// message ID headers, and an optional truncated hex prefix.
//
// Usage:
//   frida -U <TARGET_PACKAGE> -l scripts/tracing/trace_socket_frames.js
//   frida -U -f <TARGET_PACKAGE> -l scripts/tracing/trace_socket_frames.js
//
// Privacy note: set HEADER_ONLY = true when sharing logs publicly to avoid
// capturing payload bytes that may contain session tokens or account IDs.

'use strict';

var MAXLEN = 512;       // Ignore oversized bulk transfers
var DUMP_BYTES = 96;    // Max bytes included in hex preview
var HEADER_ONLY = false; // Set true to log only 2-byte message ID headers

function hexdump(buf, len) {
    var n = Math.min(len, HEADER_ONLY ? 2 : DUMP_BYTES);
    var out = '';
    try {
        var bytes = new Uint8Array(buf.readByteArray(n));
        for (var i = 0; i < bytes.length; i++) {
            out += ('0' + bytes[i].toString(16)).slice(-2) + ' ';
        }
    } catch (e) {
        out = '<unreadable>';
    }
    return out.trim();
}

function tagMsg(buf, len) {
    if (len < 2) return 'len<2';
    try {
        var b = new Uint8Array(buf.readByteArray(2));
        var be = (b[0] << 8) | b[1];
        var le = b[0] | (b[1] << 8);
        return 'msgId(be)=' + be + ' msgId(le)=' + le;
    } catch (e) {
        return '';
    }
}

function hookSend() {
    var p = Module.getExportByName(null, 'send');
    if (!p) {
        console.log('[!] send() export not found');
        return;
    }
    Interceptor.attach(p, {
        onEnter: function (args) {
            this.fd = args[0].toInt32();
            this.buf = args[1];
            this.len = args[2].toInt32();
        },
        onLeave: function (ret) {
            var n = ret.toInt32();
            if (n <= 0 || n > MAXLEN) return;
            console.log('[SEND fd=' + this.fd + ' ' + n + 'B] ' + tagMsg(this.buf, n));
            console.log('   ' + hexdump(this.buf, n));
        }
    });
}

function hookRecv() {
    var p = Module.getExportByName(null, 'recv');
    if (!p) {
        console.log('[!] recv() export not found');
        return;
    }
    Interceptor.attach(p, {
        onEnter: function (args) {
            this.fd = args[0].toInt32();
            this.buf = args[1];
        },
        onLeave: function (ret) {
            var n = ret.toInt32();
            if (n <= 0 || n > MAXLEN) return;
            console.log('[RECV fd=' + this.fd + ' ' + n + 'B] ' + tagMsg(this.buf, n));
            console.log('   ' + hexdump(this.buf, n));
        }
    });
}

console.log('=== Passive socket frame tracer: attaching send/recv ===');
hookSend();
hookRecv();
console.log('=== Ready. Trigger target UI actions to record framing headers ===');
