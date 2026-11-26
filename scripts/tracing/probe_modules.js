// probe_modules.js
// Passive Frida inspection script: prints process architecture, platform,
// loaded engine/TLS/crypto native libraries, and active Android package name.
//
// Usage:
//   frida -U <TARGET_PACKAGE> -l scripts/tracing/probe_modules.js

'use strict';

console.log('=== FRIDA ATTACH OK ===');
console.log('Arch:', Process.arch);
console.log('Platform:', Process.platform);

const TARGET_KEYWORDS = ['laya', 'ssl', 'crypto'];

Process.enumerateModules()
    .filter(function (m) {
        const lower = m.name.toLowerCase();
        return TARGET_KEYWORDS.some(function (k) {
            return lower.indexOf(k) !== -1;
        });
    })
    .forEach(function (m) {
        console.log(m.name, m.base, m.size, m.path);
    });

Java.perform(function () {
    const ActivityThread = Java.use('android.app.ActivityThread');
    const app = ActivityThread.currentApplication();
    if (app) {
        console.log('Package:', app.getApplicationContext().getPackageName());
    }
});
