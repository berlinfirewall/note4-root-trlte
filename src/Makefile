# Cross-compile iovy for ARM32 (SM-N910V, Android 5.1.1)
#
# Requirements: arm-linux-gnueabihf-gcc (tested with gcc 14 from Debian and
# gcc-linaro 4.8).  The static binary runs on Android 5.1.1 (arm32).

# (GNU make predefines CC=cc, so ?= would not take effect; a command-line
#  CC=... still overrides this assignment)
CC      = arm-linux-gnueabihf-gcc
CFLAGS  ?= -static -O2 -pthread -fcommon -Iinclude -include compat.h
SRCS     = main.c getroot.c flex_array.c sid.c offsets.c

all: iovy

iovy: $(SRCS) $(wildcard include/*.h)
	$(CC) $(CFLAGS) -o $@ $(SRCS)

clean:
	rm -f iovy *.o

.PHONY: all clean
