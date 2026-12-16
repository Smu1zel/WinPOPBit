CC ?= gcc
CFLAGS = -O2 -Wall -Wextra -Werror -std=c99 -fno-builtin -fno-tree-loop-distribute-patterns
LDFLAGS = -shared -s -nostdlib -Wl,--entry,DllMain -Wl,--kill-at

TARGET = api-ms-win-core-path-l1-1-0.dll

all: $(TARGET)

$(TARGET): api-ms-win-core-path-l1-1-0.c api-ms-win-core-path-l1-1-0.def
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ api-ms-win-core-path-l1-1-0.c api-ms-win-core-path-l1-1-0.def -lkernel32

clean:
	rm -f $(TARGET)

.PHONY: all clean
