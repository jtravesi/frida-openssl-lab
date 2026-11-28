// PoC 02: TLS key logging, Frida agent.
//
// OpenSSL can already report the secrets of every TLS connection, through
// SSL_CTX_set_keylog_callback(): it is what SSLKEYLOGFILE support is built
// on. Most programs never turn it on. This agent turns it on from inside
// the process, for every context, and sends each line to keylog.py.
//
// If the program has its own key log callback, it keeps getting called.

'use strict';

let installed = false;

function install(libssl) {
    if (installed)
        return;
    const find = name => libssl.findExportByName(name);
    const setKeylogCallback = find('SSL_CTX_set_keylog_callback');
    const getKeylogCallback = find('SSL_CTX_get_keylog_callback');
    const getContext = find('SSL_get_SSL_CTX');
    const sslNew = find('SSL_new');
    if (!setKeylogCallback || !getKeylogCallback || !getContext || !sslNew)
        return;  // OpenSSL before 1.1.1, or not OpenSSL
    installed = true;

    const setCallback = new NativeFunction(setKeylogCallback, 'void', ['pointer', 'pointer']);
    const getCallback = new NativeFunction(getKeylogCallback, 'pointer', ['pointer']);
    const contextOf = new NativeFunction(getContext, 'pointer', ['pointer']);

    // The program's own callback for each context, to call after ours.
    const programCallbacks = new Map();

    // void (*cb)(const SSL *ssl, const char *line)
    const keylog = new NativeCallback((ssl, line) => {
        send({ module: libssl.name, line: line.readUtf8String() });
        const own = programCallbacks.get(contextOf(ssl).toString());
        if (own)
            own(ssl, line);
    }, 'void', ['pointer', 'pointer']);

    function remember(ctx, callback) {
        if (callback.isNull() || callback.equals(keylog))
            return;
        programCallbacks.set(ctx.toString(), new NativeFunction(callback, 'void', ['pointer', 'pointer']));
    }

    // Every connection starts with SSL_new(ctx): make sure its context
    // reports to us. Contexts created before the agent was loaded (when
    // attaching to a running process) are covered too.
    Interceptor.attach(sslNew, {
        onEnter(args) {
            const ctx = args[0];
            const current = getCallback(ctx);
            if (!current.equals(keylog)) {
                remember(ctx, current);
                setCallback(ctx, keylog);
            }
        },
    });

    // If the program sets its own callback later, keep ours in place and
    // call its callback from ours.
    Interceptor.attach(setKeylogCallback, {
        onEnter(args) {
            if (!args[1].equals(keylog)) {
                remember(args[0], args[1]);
                args[1] = keylog;
            }
        },
    });

    send({ installed: libssl.name });
}

// libssl is usually loaded together with the program, but some programs
// load it later (Python, plugins). Install now if it is already present,
// otherwise wait for the module to appear.
function tryInstall() {
    for (const module of Process.enumerateModules()) {
        if (/libssl(\.|-|$)/.test(module.name)) {
            install(module);
            return installed;
        }
    }
    return false;
}

if (!tryInstall()) {
    const dlopen = Module.findGlobalExportByName('dlopen') || Module.findGlobalExportByName('dlmopen');
    if (dlopen) {
        Interceptor.attach(dlopen, { onLeave() { tryInstall(); } });
    }
}
