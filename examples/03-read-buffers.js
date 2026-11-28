// Example 3: read buffers passed to a function. Hooks EVP_EncryptUpdate()
// and prints each message before and after encryption. Run it against
// build/crypto_calls.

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

function EVP_EncryptUpdate() {
    var name = 'EVP_EncryptUpdate';
        var address = Module.findGlobalExportByName(name);

        if(address == null)
        {
            console.log("Function " +  name + "() not found!");
        }
        else
        {
            var moduleName = DebugSymbol.fromAddress(address).moduleName;
            console.log('[!] Hooking: ' + name + ' @ 0x' + address.toString(16));
            try {
                Interceptor.attach(address, {

                    onEnter: function(args) {
                        console.log(name + "() [" + moduleName + "]");

                        // int EVP_EncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out,
                        // int *outl, const unsigned char *in, int inl)

                        this.out = args[1];
                        this.outl = args[2];

                        // Read the message now: when out and in are the same buffer,
                        // the encrypted bytes have replaced it by the time onLeave runs.
                        this.inl = args[4].toInt32();
                        this.message = args[3].readByteArray(this.inl);
                    },

                    onLeave: function(result) {
                        console.log(utils.colors.green('Message to encrypt: ' +
                            textOrHex(this.message) + ' Size: ' + this.inl));
                        // outl points to an int, not to a pointer. It can be 0: block
                        // ciphers keep an incomplete block until EVP_EncryptFinal_ex().
                        console.log(utils.colors.green('Encrypted message: ' +
                            hex(this.out.readByteArray(this.outl.readS32()))));
                    },
                });
            }
            catch (error) {
                console.error(error);
            }
        }
};

function hex(arrayBuffer)
{
    return Array.from(new Uint8Array(arrayBuffer))
        .map(n => n.toString(16).padStart(2, "0"))
        .join("");
};

// The bytes as quoted text if they are all printable ASCII, otherwise as
// hex, so binary data doesn't fill the terminal with garbage.
function textOrHex(arrayBuffer)
{
    var bytes = new Uint8Array(arrayBuffer);
    var printable = bytes.every(b => b >= 0x20 && b < 0x7f);
    return printable ? '"' + String.fromCharCode(...bytes) + '"' : hex(arrayBuffer);
}

EVP_EncryptUpdate();