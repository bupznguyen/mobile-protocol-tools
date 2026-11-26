// watch_state_order.js
// Passive read-only observer for comparing millisecond-level update ordering
// between two candidate client-side state mirrors (e.g., V8 Smi x2-encoded
// integer state vs. UI projection) during differential protocol experiments.
// Performs zero memory writes.
//
// Configure ADDR_A and ADDR_B via RPC (`rpc.exports.watch(addrA, addrB)`)
// or set valid session addresses before loading on your instrumented build.

'use strict';

var DEFAULT_ADDR_A = '0x0';
var DEFAULT_ADDR_B = '0x0';
var SMI_DIVISOR = 2; // V8 31-bit Smi tagging (value << 1)
var POLL_MS = 1;

function startWatch(addrAStr, addrBStr) {
    if (!addrAStr || !addrBStr || addrAStr === '0x0' || addrBStr === '0x0') {
        console.log('[!] Configure non-zero ADDR_A and ADDR_B before watching state transitions.');
        return;
    }

    var A = ptr(addrAStr);
    var B = ptr(addrBStr);

    var lastA = A.readS32();
    var lastB = B.readS32();

    console.log('[+] Slot A raw=' + lastA + ' decoded=' + (lastA / SMI_DIVISOR));
    console.log('[+] Slot B raw=' + lastB + ' decoded=' + (lastB / SMI_DIVISOR));
    console.log('[+] Observing transition order (read-only)...');

    var start = Date.now();

    setInterval(function () {
        try {
            var a = A.readS32();
            var b = B.readS32();
            var t = Date.now() - start;

            if (a !== lastA) {
                console.log(
                    '[' + t + ' ms] Slot A changed: ' +
                    lastA + ' -> ' + a +
                    ' | decoded ' + (lastA / SMI_DIVISOR) +
                    ' -> ' + (a / SMI_DIVISOR)
                );
                lastA = a;
            }

            if (b !== lastB) {
                console.log(
                    '[' + t + ' ms] Slot B changed: ' +
                    lastB + ' -> ' + b +
                    ' | decoded ' + (lastB / SMI_DIVISOR) +
                    ' -> ' + (b / SMI_DIVISOR)
                );
                lastB = b;
            }
        } catch (e) {
            console.log('[!] Read error: ' + e);
        }
    }, POLL_MS);
}

rpc.exports = {
    watch: startWatch
};

if (DEFAULT_ADDR_A !== '0x0' && DEFAULT_ADDR_B !== '0x0') {
    startWatch(DEFAULT_ADDR_A, DEFAULT_ADDR_B);
} else {
    console.log('[*] Loaded watch_state_order.js (idle). Call rpc.exports.watch(addrA, addrB) to begin.');
}
