// probe_engine.js
// Passive Frida engine-fingerprint script: enumerates loaded native modules
// matching common mobile game and JavaScript/scripting runtimes.
//
// Usage:
//   frida -U <TARGET_PACKAGE> -l scripts/tracing/probe_engine.js

'use strict';

console.log('=== ENGINE MODULE SCAN ===');

const ENGINE_KEYWORDS = [
    'laya',
    'conch',
    'game',
    'js',
    'v8',
    'jsc',
    'quickjs',
    'lua',
    'mono',
    'unity',
    'il2cpp'
];

const mods = Process.enumerateModules();
console.log('Total modules:', mods.length);

mods.forEach(function (m) {
    const lower = m.name.toLowerCase();
    if (ENGINE_KEYWORDS.some(function (k) { return lower.indexOf(k) !== -1; })) {
        console.log(
            m.name,
            '| base:', m.base,
            '| size:', m.size,
            '| path:', m.path
        );
    }
});
