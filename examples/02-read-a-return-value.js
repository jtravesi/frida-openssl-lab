// Example 2: read a function's return value. Hooks EVP_MD_get0_name() and
// prints the name of each hash algorithm the program looks up. Run it
// against build/crypto_calls.

// Console colours
const utils = {
	colors: {
		red: function(string) {
			return '\x1b[31m' + string + '\x1b[0m';
		},

		green: function(string) {
			return '\x1b[32m' + string + '\x1b[0m';
		},
	},

    backtrace: function(context) {
        return 'Backtrace:\n' + Thread.backtrace(context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join('\n') + '\n';
    }
}

var functionName = 'EVP_MD_get0_name';
var address = Module.findGlobalExportByName(functionName);

if(address == null)
{
    console.log("Function " +  functionName + "() not found!");
}
else
{
    var moduleName = DebugSymbol.fromAddress(address).moduleName;
    console.log('[!] Hooking: ' + functionName + ' @ 0x' + address.toString(16));
        try {
        Interceptor.attach(address, {
            onLeave: function(result) {
                // const char *EVP_MD_get0_name(const EVP_MD *md)
                console.log(utils.colors.green('Hash Type: ' + result.readUtf8String()));
            },
        });
    }
    catch (error) {
        console.error(error);
    }
}
