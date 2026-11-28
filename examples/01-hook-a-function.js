// Example 1: hook a function of the program itself and print its
// arguments and return value. Run it against build/add.

// Name of the function to hook
var functionName = 'add';

// Find its address from the program's debug symbols. When the symbol
// doesn't exist, the address is a null pointer, not null.
var address = DebugSymbol.fromName(functionName).address;

if (!address.isNull()) {
    // Name of the module the address belongs to
    var moduleName = DebugSymbol.fromAddress(address).moduleName;
    console.log('[!] Hooking: ' + functionName + ' @ ' + address);
    try {
        Interceptor.attach(address, {
            // What to do when the function is called
            onEnter: function(args) {
                // int add(int a, int b)

                // Read the arguments and print them
                var a = args[0];
                var b = args[1];
                console.log(functionName + "() [" + moduleName + "]");
                console.log('a: ' + a.toInt32());
                console.log('b: ' + b.toInt32());
            },
            // What to do when the function returns
            onLeave: function(result) {
                console.log("Sum: " + result.toInt32());
            },
        });
    }
    catch (error) {
        console.error(error);
    }
}
else
{
    console.log("Could not find the address of " + functionName + "()")
}