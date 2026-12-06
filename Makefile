CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -std=c11
LDLIBS += -lcrypto

all: adacrypt
adacrypt: main.c
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)
test: adacrypt
	sh tests/test.sh
clean:
	rm -f adacrypt
.PHONY: all test clean
