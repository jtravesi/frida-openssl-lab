# Builds the target programs into build/.
CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra

TARGETS := build/add build/crypto_calls build/legacy_app

all: $(TARGETS)

# Without optimisations, so add() keeps a full prologue: optimised, it
# shrinks to two instructions, too short for Frida to hook.
build/add: targets/add.c | build
	$(CC) $(CFLAGS) -O0 -o $@ $<

build/crypto_calls: targets/crypto_calls.c | build
	$(CC) $(CFLAGS) -o $@ $< -lcrypto

build/legacy_app: targets/legacy_app.c | build
	$(CC) $(CFLAGS) -o $@ $< -lcrypto

build:
	mkdir -p build

clean:
	rm -rf build

.PHONY: all clean
